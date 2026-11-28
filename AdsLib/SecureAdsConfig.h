// SPDX-License-Identifier: MIT
/**
   Copyright (c) Beckhoff Automation GmbH & Co. KG
 */

#pragma once

#include <string>

namespace bhf
{
namespace ads
{
struct SecureAdsConfig {
	enum class Mode { SSC, SCA, PSK };

	Mode mode = Mode::SCA;
	/** SSC/SCA: PEM path to client certificate */
	std::string certPath;
	/** SSC/SCA: PEM path to client private key */
	std::string keyPath;
	/** SCA: PEM path to CA certificate */
	std::string caPath;
	/** SSC: username for first-time route registration */
	std::string username;
	/** SSC: first-time registration password; PSK: password for key derivation */
	std::string password;
	/** PSK: identity string; key = SHA-256(UPPER(identity) + password) */
	std::string pskIdentity;
};
}
}
