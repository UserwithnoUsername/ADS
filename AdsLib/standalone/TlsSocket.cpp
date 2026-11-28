// SPDX-License-Identifier: MIT
/**
   Copyright (c) Beckhoff Automation GmbH & Co. KG
 */

#include "TlsSocket.h"
#include "Log.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <stdexcept>

#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

static std::string opensslError()
{
	const unsigned long e = ERR_get_error();
	if (!e) {
		return "unknown OpenSSL error";
	}
	char buf[256];
	ERR_error_string_n(e, buf, sizeof(buf));
	return std::string(buf);
}

int TlsSocket::pskExIndex()
{
	static int idx =
		SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
	return idx;
}

std::vector<uint8_t> TlsSocket::derivePsk(const std::string &identity,
					  const std::string &password)
{
	std::string upper;
	upper.reserve(identity.size());
	for (unsigned char c : identity) {
		upper += static_cast<char>(toupper(c));
	}
	const std::string data = upper + password;
	std::vector<uint8_t> digest(SHA256_DIGEST_LENGTH);
	SHA256(reinterpret_cast<const uint8_t *>(data.data()), data.size(),
	       digest.data());
	return digest;
}

unsigned int TlsSocket::pskClientCallback(SSL *ssl, const char * /*hint*/,
					  char *identity, unsigned int maxIdLen,
					  unsigned char *psk,
					  unsigned int maxPskLen)
{
	auto *sock =
		static_cast<TlsSocket *>(SSL_get_ex_data(ssl, pskExIndex()));
	if (!sock || sock->m_DerivedPsk.empty() || !maxIdLen) {
		return 0;
	}

	const size_t idLen =
		std::min(sock->m_PskIdentity.size(), size_t(maxIdLen - 1));
	memcpy(identity, sock->m_PskIdentity.c_str(), idLen);
	identity[idLen] = '\0';

	const size_t keyLen =
		std::min(sock->m_DerivedPsk.size(), size_t(maxPskLen));
	memcpy(psk, sock->m_DerivedPsk.data(), keyLen);
	return static_cast<unsigned int>(keyLen);
}

static int sscVerifyCallback(int /*preverify_ok*/, X509_STORE_CTX *ctx)
{
	switch (X509_STORE_CTX_get_error(ctx)) {
	case X509_V_OK:
	case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
	case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
	case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
	case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
		return 1;
	default:
		return 0;
	}
}

TlsSocket::TlsSocket(const struct addrinfo *host,
		     const bhf::ads::SecureAdsConfig &config)
	: TcpSocket(host)
	, m_Ctx(nullptr, SSL_CTX_free)
	, m_Ssl(nullptr, SSL_free)
{
	InitCtx(config);

	m_Ssl.reset(SSL_new(m_Ctx.get()));
	if (!m_Ssl) {
		throw std::runtime_error("SSL_new failed: " + opensslError());
	}
	SSL_set_fd(m_Ssl.get(), static_cast<int>(m_Socket));

	if (!m_DerivedPsk.empty()) {
		SSL_set_ex_data(m_Ssl.get(), pskExIndex(), this);
		SSL_set_psk_client_callback(m_Ssl.get(), pskClientCallback);
	}

	if (SSL_connect(m_Ssl.get()) != 1) {
		throw std::runtime_error("TLS handshake failed: " +
					 opensslError());
	}
}

void TlsSocket::InitCtx(const bhf::ads::SecureAdsConfig &config)
{
	m_Ctx.reset(SSL_CTX_new(TLS_client_method()));
	if (!m_Ctx) {
		throw std::runtime_error("SSL_CTX_new failed: " +
					 opensslError());
	}
	const auto ctx = m_Ctx.get();

	SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
	SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);

	if (config.mode == bhf::ads::SecureAdsConfig::Mode::PSK) {
		m_PskIdentity = config.pskIdentity;
		m_DerivedPsk = derivePsk(config.pskIdentity, config.password);

		if (SSL_CTX_set_cipher_list(ctx, "PSK-AES256-CBC-SHA384:"
						 "PSK-AES128-CBC-SHA256:"
						 "PSK-AES256-CBC-SHA:"
						 "PSK-AES128-CBC-SHA") != 1) {
			throw std::runtime_error(
				"Failed to set PSK cipher list: " +
				opensslError());
		}
		SSL_CTX_set_options(ctx, SSL_OP_NO_ENCRYPT_THEN_MAC |
						 SSL_OP_NO_TICKET);
#ifdef SSL_OP_NO_EXTENDED_MASTER_SECRET
		SSL_CTX_set_options(ctx, SSL_OP_NO_EXTENDED_MASTER_SECRET);
#endif
		SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
		return;
	}

	if (SSL_CTX_use_certificate_file(ctx, config.certPath.c_str(),
					 SSL_FILETYPE_PEM) != 1) {
		throw std::runtime_error("Failed to load cert '" +
					 config.certPath +
					 "': " + opensslError());
	}
	if (SSL_CTX_use_PrivateKey_file(ctx, config.keyPath.c_str(),
					SSL_FILETYPE_PEM) != 1) {
		throw std::runtime_error("Failed to load key '" +
					 config.keyPath +
					 "': " + opensslError());
	}
	if (!SSL_CTX_check_private_key(ctx)) {
		throw std::runtime_error("Cert/key mismatch: " +
					 opensslError());
	}

	if (config.mode == bhf::ads::SecureAdsConfig::Mode::SCA) {
		if (!config.caPath.empty() &&
		    SSL_CTX_load_verify_locations(ctx, config.caPath.c_str(),
						  nullptr) != 1) {
			throw std::runtime_error("Failed to load CA '" +
						 config.caPath +
						 "': " + opensslError());
		}
		SSL_CTX_set_verify(
			ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
			nullptr);
	} else {
		SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, sscVerifyCallback);
	}
}

size_t TlsSocket::read(uint8_t *buffer, size_t maxBytes, timeval *timeout) const
{
	/* already decrypted data would never wake up select() */
	if (!SSL_pending(m_Ssl.get()) && !Select(timeout)) {
		return 0;
	}

	const int toRead = static_cast<int>(
		std::min<size_t>(maxBytes, std::numeric_limits<int>::max()));
	const int n = SSL_read(m_Ssl.get(), buffer, toRead);
	if (n > 0) {
		return static_cast<size_t>(n);
	}
	const int err = SSL_get_error(m_Ssl.get(), n);
	if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
		return 0;
	}
	if (err == SSL_ERROR_ZERO_RETURN || err == SSL_ERROR_SYSCALL) {
		throw std::runtime_error("connection closed by remote");
	}
	throw std::runtime_error("SSL_read failed: " + opensslError());
}

size_t TlsSocket::write(const Frame &frame) const
{
	if (frame.size() > std::numeric_limits<int>::max()) {
		LOG_ERROR("frame length: "
			  << frame.size()
			  << " exceeds maximum length for sockets");
		return 0;
	}

	const int n = SSL_write(m_Ssl.get(), frame.data(),
				static_cast<int>(frame.size()));
	if (n <= 0) {
		LOG_ERROR("SSL_write failed: " << opensslError());
		return 0;
	}
	return static_cast<size_t>(n);
}
