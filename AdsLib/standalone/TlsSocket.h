// SPDX-License-Identifier: MIT
/**
   Copyright (c) Beckhoff Automation GmbH & Co. KG
 */

#pragma once

#include "SecureAdsConfig.h"
#include "Sockets.h"

#include <openssl/ssl.h>
#include <memory>
#include <string>
#include <vector>

/**
 * TcpSocket, which wraps all payload into a TLS 1.2 session. The TCP
 * connection handling is inherited from TcpSocket, only read() and
 * write() are replaced.
 */
struct TlsSocket : TcpSocket {
	TlsSocket(const struct addrinfo *host,
		  const bhf::ads::SecureAdsConfig &config);

	using TcpSocket::read;
	size_t read(uint8_t *buffer, size_t maxBytes,
		    timeval *timeout) const override;
	size_t write(const Frame &frame) const override;

    private:
	std::unique_ptr<SSL_CTX, void (*)(SSL_CTX *)> m_Ctx;
	std::unique_ptr<SSL, void (*)(SSL *)> m_Ssl;
	std::vector<uint8_t> m_DerivedPsk;
	std::string m_PskIdentity;

	void InitCtx(const bhf::ads::SecureAdsConfig &config);

	static int pskExIndex();
	static unsigned int pskClientCallback(SSL *ssl, const char *hint,
					      char *identity,
					      unsigned int maxIdLen,
					      unsigned char *psk,
					      unsigned int maxPskLen);
	static std::vector<uint8_t> derivePsk(const std::string &identity,
					      const std::string &password);
};
