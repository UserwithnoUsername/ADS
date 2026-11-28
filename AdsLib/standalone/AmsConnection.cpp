// SPDX-License-Identifier: MIT
/**
   Copyright (c) Beckhoff Automation GmbH & Co. KG
 */

#include "AmsConnection.h"
#include "Log.h"
#include "TlsConnectInfo.h"
#ifdef BHF_ADS_USE_OPENSSL
#include "TlsSocket.h"
#endif

#include <algorithm>

static std::unique_ptr<TcpSocket>
CreateTlsSocket(const struct addrinfo *const destination,
		const bhf::ads::SecureAdsConfig &config)
{
#ifdef BHF_ADS_USE_OPENSSL
	return std::unique_ptr<TcpSocket>(new TlsSocket{ destination, config });
#else
	(void)destination;
	(void)config;
	throw std::runtime_error(
		"Secure ADS is not available, AdsLib was built without OpenSSL");
#endif
}

AmsResponse::AmsResponse()
	: request(nullptr)
	, wasWritten(false)
{
}

void AmsResponse::Notify(const uint32_t error)
{
	std::unique_lock<std::mutex> lock(mutex);
	errorCode = error;
	wasWritten = true;
	cv.notify_all();
}

uint32_t AmsResponse::Wait()
{
	std::unique_lock<std::mutex> lock(mutex);

	cv.wait_until(lock, request.load()->deadline,
		      [&]() { return !invokeId.load(); });

	if (invokeId.exchange(0)) {
		/* invokeId wasn't consumed -> AmsConnection::recv() didn't got a valid response until now */
		return ADSERR_CLIENT_SYNCTIMEOUT;
	}

	/* AmsConnection::recv() is currently processing a response and using the user supplied buffer, we need to wait until that finished */
	cv.wait(lock, [&]() { return wasWritten; });
	return errorCode;
}

SharedDispatcher
AmsConnection::DispatcherListAdd(const VirtualConnection &connection)
{
	const auto dispatcher = DispatcherListGet(connection);
	if (dispatcher) {
		return dispatcher;
	}
	std::lock_guard<std::recursive_mutex> lock(dispatcherListMutex);
	return dispatcherList
		.emplace(connection,
			 std::make_shared<NotificationDispatcher>(std::bind(
				 &AmsConnection::DeleteNotification, this,
				 connection.second, std::placeholders::_1,
				 std::placeholders::_2, connection.first)))
		.first->second;
}

SharedDispatcher
AmsConnection::DispatcherListGet(const VirtualConnection &connection)
{
	std::lock_guard<std::recursive_mutex> lock(dispatcherListMutex);

	const auto it = dispatcherList.find(connection);
	if (it != dispatcherList.end()) {
		return it->second;
	}
	return {};
}

AmsConnection::AmsConnection(Router &__router,
			     const struct addrinfo *const destination)
	: router(__router)
	, socketPtr(new TcpSocket{ destination })
	, socket(*socketPtr)
	, secure(false)
	, refCount(0)
	, invokeId(0)
	, ownIp(socket.Connect())
{
	receiver = std::thread(&AmsConnection::TryRecv, this);
}

AmsConnection::AmsConnection(Router &__router,
			     const struct addrinfo *const destination,
			     const bhf::ads::SecureAdsConfig &config,
			     const AmsNetId localNetId)
	: router(__router)
	, socketPtr(CreateTlsSocket(destination, config))
	, socket(*socketPtr)
	, secure(true)
	, refCount(0)
	, invokeId(0)
	, ownIp(socket.Connect())
{
	SecureConnect(config, localNetId ? localNetId : AmsNetId{ ownIp });
	receiver = std::thread(&AmsConnection::TryRecv, this);
}

AmsConnection::~AmsConnection()
{
	socketPtr->Shutdown();
	receiver.join();
}

void AmsConnection::SecureConnect(const bhf::ads::SecureAdsConfig &config,
				  const AmsNetId localNetId)
{
	const bool isSSC =
		(config.mode == bhf::ads::SecureAdsConfig::Mode::SSC);
	const bool addRemote = isSSC && !config.username.empty();
	const auto userLen = static_cast<uint8_t>(
		addRemote ? std::min<size_t>(config.username.size(), 255) : 0);
	const auto pwdLen = static_cast<uint8_t>(
		addRemote ? std::min<size_t>(config.password.size(), 255) : 0);

	TlsConnectInfoBase info = {};
	uint16_t flags = isSSC ? TlsConnectInfo::FLAG_SELF_SIGNED : 0;
	if (addRemote) {
		flags |= TlsConnectInfo::FLAG_ADD_REMOTE |
			 TlsConnectInfo::FLAG_IP_ADDR |
			 TlsConnectInfo::FLAG_IGNORE_CN;
	}
	info.totalLength = bhf::ads::htole(
		static_cast<uint16_t>(sizeof(info) + userLen + pwdLen));
	info.flags = bhf::ads::htole(flags);
	info.version = TlsConnectInfo::VERSION;
	info.netId = localNetId;
	info.userLen = userLen;
	info.pwdLen = pwdLen;
	gethostname(info.hostname, sizeof(info.hostname) - 1);

	Frame frame{ sizeof(info) + userLen + pwdLen };
	frame.prepend(config.password.data(), pwdLen);
	frame.prepend(config.username.data(), userLen);
	frame.prepend(info);
	if (frame.size() != socket.write(frame)) {
		throw std::runtime_error(
			"Secure ADS: sending connect info failed");
	}

	timeval timeout{ 5, 0 };
	Receive(&info, sizeof(info), &timeout);
	const auto length = bhf::ads::letoh(info.totalLength);
	if (length > sizeof(info)) {
		ReceiveJunk(length - sizeof(info));
	}

	if (!(bhf::ads::letoh(info.flags) & TlsConnectInfo::FLAG_RESPONSE)) {
		throw std::runtime_error(
			"Secure ADS: connect info response expected");
	}
	if (info.error) {
		throw std::runtime_error(
			"Secure ADS: target rejected connection with error: " +
			std::to_string(info.error));
	}
}

SharedDispatcher
AmsConnection::CreateNotifyMapping(uint32_t hNotify,
				   std::shared_ptr<Notification> notification)
{
	auto dispatcher = DispatcherListAdd(notification->connection);
	notification->hNotify(hNotify);
	dispatcher->Emplace(hNotify, notification);
	return dispatcher;
}

long AmsConnection::DeleteNotification(const AmsAddr &amsAddr, uint32_t hNotify,
				       uint32_t tmms, uint16_t port)
{
	AmsRequest request{ amsAddr,
			    port,
			    AoEHeader::DEL_DEVICE_NOTIFICATION,
			    0,
			    nullptr,
			    nullptr,
			    sizeof(hNotify) };
	request.frame.prepend(bhf::ads::htole(hNotify));
	return AdsRequest(request, tmms);
}

bool AmsConnection::IsConnectedTo(const struct addrinfo *targetAddresses) const
{
	return socket.IsConnectedTo(targetAddresses);
}

AmsResponse *AmsConnection::Write(AmsRequest &request, const AmsAddr srcAddr)
{
	const AoEHeader aoeHeader{ request.destAddr.netId,
				   request.destAddr.port,
				   srcAddr.netId,
				   srcAddr.port,
				   request.cmdId,
				   static_cast<uint32_t>(request.frame.size()),
				   GetInvokeId() };
	request.frame.prepend<AoEHeader>(aoeHeader);

	if (!secure) {
		const AmsTcpHeader header{ static_cast<uint32_t>(
			request.frame.size()) };
		request.frame.prepend<AmsTcpHeader>(header);
	}

	auto response = Reserve(&request, srcAddr.port);

	if (!response) {
		return nullptr;
	}

	response->invokeId.store(aoeHeader.invokeId());
	if (request.frame.size() != socket.write(request.frame)) {
		response->Release();
		return nullptr;
	}
	return response;
}

long AmsConnection::AdsRequest(AmsRequest &request, const uint32_t timeout)
{
	AmsAddr srcAddr;
	const auto status = router.GetLocalAddress(request.port, &srcAddr);
	if (status) {
		return status;
	}
	request.SetDeadline(timeout);
	AmsResponse *response = Write(request, srcAddr);
	if (response) {
		const auto errorCode = response->Wait();

		response->Release();
		return errorCode;
	}
	return -1;
}

uint32_t AmsConnection::GetInvokeId()
{
	uint32_t result;
	do {
		result = invokeId.fetch_add(1);
	} while (!result);
	return result;
}

AmsResponse *AmsConnection::GetPending(const uint32_t id, const uint16_t port)
{
	const uint16_t portIndex = port - Router::PORT_BASE;
	if (portIndex >= Router::NUM_PORTS_MAX) {
		LOG_WARN("Port 0x" << std::hex << port << " is out of range");
		return nullptr;
	}

	auto currentId = id;
	if (queue[portIndex].invokeId.compare_exchange_strong(currentId, 0)) {
		return &queue[portIndex];
	}
	LOG_WARN("InvokeId mismatch: waiting for 0x" << std::hex << currentId
						     << " received 0x" << id);
	return nullptr;
}

AmsResponse *AmsConnection::Reserve(AmsRequest *request, const uint16_t port)
{
	AmsRequest *isFree = nullptr;
	if (!queue[port - Router::PORT_BASE].request.compare_exchange_strong(
		    isFree, request)) {
		LOG_WARN("Port: " << port << " already in use as " << isFree);
		return nullptr;
	}
	return &queue[port - Router::PORT_BASE];
}

void AmsResponse::Release()
{
	wasWritten = false;
	request.store(nullptr);
}

void AmsConnection::Receive(void *buffer, size_t bytesToRead,
			    timeval *timeout) const
{
	auto pos = reinterpret_cast<uint8_t *>(buffer);
	while (bytesToRead) {
		const size_t bytesRead = socket.read(pos, bytesToRead, timeout);
		bytesToRead -= bytesRead;
		pos += bytesRead;
	}
}

void AmsConnection::Receive(void *buffer, size_t bytesToRead,
			    const Timepoint &deadline) const
{
	const auto now = std::chrono::steady_clock::now();
	const auto usec = std::chrono::duration_cast<std::chrono::microseconds>(
				  deadline - now)
				  .count();
	if (usec <= 0) {
		throw Socket::TimeoutEx("deadline reached already!!!");
	}

	timeval timeout{ (long)(usec / 1000000), (int)(usec % 1000000) };
	Receive(buffer, bytesToRead, &timeout);
}

void AmsConnection::ReceiveJunk(size_t bytesToRead) const
{
	uint8_t buffer[1024];
	while (bytesToRead > sizeof(buffer)) {
		Receive(buffer, sizeof(buffer));
		bytesToRead -= sizeof(buffer);
	}
	Receive(buffer, bytesToRead);
}

template <class T>
void AmsConnection::ReceiveFrame(AmsResponse *const response, size_t bytesLeft,
				 uint32_t aoeError) const
{
	AmsRequest *const request = response->request.load();
	const auto responseId = response->invokeId.load();
	T header;

	if (aoeError) {
		response->Notify(aoeError);
		ReceiveJunk(bytesLeft);
		return;
	}

	if (bytesLeft < sizeof(header)) {
		LOG_WARN("Frame too short: " << std::dec << bytesLeft << '<'
					     << sizeof(header));
		response->Notify(ADSERR_DEVICE_INVALIDSIZE);
		ReceiveJunk(bytesLeft);
		return;
	}

	if (bytesLeft > sizeof(header) + request->bufferLength) {
		LOG_WARN("Frame too long: "
			 << std::dec << bytesLeft << '>'
			 << sizeof(header) + request->bufferLength);
		response->Notify(ADSERR_DEVICE_INVALIDSIZE);
		ReceiveJunk(bytesLeft);
		return;
	}

	try {
		Receive(&header, sizeof(header), request->deadline);
		bytesLeft -= sizeof(header);
		Receive(request->buffer, bytesLeft, request->deadline);

		if (request->bytesRead) {
			// We already checked bytesLeft <= request->bufferLength
			const auto v = static_cast<std::remove_pointer<decltype(
				AmsRequest::bytesRead)>::type>(bytesLeft);
			*(request->bytesRead) = v;
		}
		response->Notify(header.result());
	} catch (const Socket::TimeoutEx &) {
		LOG_WARN("InvokeId of response: " << std::dec << responseId
						  << " timed out");
		response->Notify(ADSERR_CLIENT_SYNCTIMEOUT);
		ReceiveJunk(bytesLeft);
	}
}

bool AmsConnection::ReceiveNotification(const AoEHeader &header)
{
	const auto dispatcher = DispatcherListGet(
		VirtualConnection{ header.targetPort(), header.sourceAms() });
	if (!dispatcher) {
		ReceiveJunk(header.length());
		LOG_WARN("No dispatcher found for notification");
		return false;
	}

	auto &ring = dispatcher->ring;
	auto bytesLeft = header.length();
	const size_t bytesNeeded = sizeof(bytesLeft) + bytesLeft;
	if ((bytesNeeded < bytesLeft) || (bytesNeeded > ring.BytesFree())) {
		ReceiveJunk(bytesLeft);
		LOG_WARN("port " << std::dec << header.targetPort()
				 << " receive buffer was full");
		return false;
	}

	/** store AoEHeader.length() in ring buffer to support notification parsing */
	for (size_t i = 0; i < sizeof(bytesLeft); ++i) {
		*ring.write = (bytesLeft >> (8 * i)) & 0xFF;
		ring.Write(1);
	}

	auto chunk = ring.WriteChunk();
	while (bytesLeft > chunk) {
		Receive(ring.write, chunk);
		ring.Write(chunk);
		// We already checked bytesLeft > chunk, well it was not obvious enough for MSVC
		bytesLeft -= static_cast<decltype(bytesLeft)>(chunk);
		chunk = ring.WriteChunk();
	}
	Receive(ring.write, bytesLeft);
	ring.Write(bytesLeft);
	dispatcher->Notify();
	return true;
}

void AmsConnection::TryRecv()
{
	try {
		Recv();
	} catch (const std::runtime_error &e) {
		LOG_INFO(e.what());
	}
}

void AmsConnection::Recv()
{
	AmsTcpHeader amsTcpHeader;
	AoEHeader aoeHeader;
	for (; ownIp;) {
		/* Secure ADS frames have no AMS/TCP header */
		if (!secure) {
			Receive(amsTcpHeader);
			if (sizeof(aoeHeader) > amsTcpHeader.length()) {
				LOG_WARN("Frame to short to be AoE");
				ReceiveJunk(amsTcpHeader.length());
				continue;
			}
		}

		Receive(aoeHeader);
		const size_t bytesLeft =
			secure ? aoeHeader.length() :
				 amsTcpHeader.length() - sizeof(aoeHeader);
		if (aoeHeader.length() != bytesLeft) {
			LOG_WARN("AoE length " << std::dec << aoeHeader.length()
					       << " doesn't match the frame: "
					       << std::dec << bytesLeft);
			ReceiveJunk(bytesLeft);
			continue;
		}

		if (aoeHeader.cmdId() == AoEHeader::DEVICE_NOTIFICATION) {
			ReceiveNotification(aoeHeader);
			continue;
		}

		auto response = GetPending(aoeHeader.invokeId(),
					   aoeHeader.targetPort());
		if (!response) {
			LOG_WARN("No response pending");
			ReceiveJunk(aoeHeader.length());
			continue;
		}

		switch (aoeHeader.cmdId()) {
		case AoEHeader::READ_DEVICE_INFO:
		case AoEHeader::WRITE:
		case AoEHeader::READ_STATE:
		case AoEHeader::WRITE_CONTROL:
		case AoEHeader::ADD_DEVICE_NOTIFICATION:
		case AoEHeader::DEL_DEVICE_NOTIFICATION:
			ReceiveFrame<AoEResponseHeader>(response,
							aoeHeader.length(),
							aoeHeader.errorCode());
			continue;

		case AoEHeader::READ:
		case AoEHeader::READ_WRITE:
			ReceiveFrame<AoEReadResponseHeader>(
				response, aoeHeader.length(),
				aoeHeader.errorCode());
			continue;

		default:
			LOG_WARN("Unkown AMS command id");
			response->Notify(ADSERR_CLIENT_SYNCRESINVALID);
			ReceiveJunk(aoeHeader.length());
		}
	}
}
