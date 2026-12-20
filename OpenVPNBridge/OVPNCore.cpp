// Separate translation unit for the core client API (SPEC 3.2).
#include <client/ovpncli.cpp>

#if defined(OPENVPN_EXTERNAL_TUN_FACTORY)
#include "OVPNPacketTun.hpp"
#endif
