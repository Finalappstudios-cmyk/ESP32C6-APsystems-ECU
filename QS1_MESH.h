#pragma once
#include "PAIRING_PROTOCOL.h"

// The part of a Zigbee coordinator that QS1 inverters rely on, and that this raw
// transport did not have: link status, many-to-one routing, route discovery and
// polls addressed to one inverter. Each part can be switched while running, so
// they can be compared on the same installation without a new build.
enum MeshMode : uint8_t {
  MESH_UNICAST      = 1,   // ask one inverter at a time instead of broadcasting
  MESH_REST         = 2,   // then one broadcast for those that did not answer
  MESH_LINK_STATUS  = 4,   // announce the ECU to its radio neighbours every 15 s
  MESH_CONCENTRATOR = 8,   // many-to-one route request once a minute
  MESH_DISCOVERY    = 16,  // look for a route when an inverter does not answer
  MESH_SOURCE_ROUTE = 32,  // send along the relays an inverter reported
  MESH_RADIO_FIRST  = 64,  // inverter frames outrank Wi-Fi on the shared radio
  MESH_LISTEN_FIRST = 128, // listening outranks Wi-Fi too, while a reply is due
  MESH_ALL          = 255
};
extern volatile uint8_t meshMode;

constexpr uint8_t MESH_MAX_RELAYS = 6;
constexpr uint8_t MESH_MAX_LINKS = 22;

struct MeshLink { uint16_t address; uint8_t costs; };  // costs: incoming | outgoing << 4

// One unsecured Zigbee NWK command frame (link status, routes, ...).
struct NwkCommand {
  uint16_t pan = 0, macDestination = 0, macSource = 0, destination = 0, source = 0;
  const uint8_t *ieee = nullptr;     // 64-bit address of the source, when present
  const uint8_t *payload = nullptr;  // payload[0] is the command
  size_t length = 0;
};

// b[0] is the PHY length; the last two captured bytes replace the FCS.
inline bool nwkHeader(const uint8_t *b, size_t captured, uint8_t type, NwkCommand &out) {
  if (!b || captured < 21 || b[0] > 127 || size_t(b[0]) + 1 != captured ||
      (pairLe16(b + 1) & ~uint16_t(0x1030)) != 0x8841) return false;
  const uint16_t fcf = pairLe16(b + 10);
  if ((fcf & 3) != type || ((fcf >> 2) & 15) != 2 || (fcf & 0x0200)) return false;
  const size_t end = captured - 2;
  size_t p = 18;
  if (fcf & 0x0800) p += 8;
  if (fcf & 0x1000) { if (p + 8 > end) return false; out.ieee = b + p; p += 8; }
  if (fcf & 0x0100) p += 1;
  if (fcf & 0x0400) { if (p + 2 > end) return false; p += 2 + size_t(b[p]) * 2; }
  if (p >= end) return false;
  out.pan = pairLe16(b + 4);
  out.macDestination = pairLe16(b + 6);
  out.macSource = pairLe16(b + 8);
  out.destination = pairLe16(b + 12);
  out.source = pairLe16(b + 14);
  out.payload = b + p;
  out.length = end - p;
  return true;
}

// Neighbours in a link status command; -1 when it is malformed. Entries beyond
// cap are counted but not copied. costs keeps the sender's own point of view:
// incoming = how well it hears that neighbour, 1 (best) to 7 (worst).
inline int meshLinkStatus(const uint8_t *p, size_t n, MeshLink *out, uint8_t cap) {
  if (!p || n < 2 || p[0] != 0x08) return -1;
  const uint8_t count = p[1] & 0x1F;
  if (n < 2 + size_t(count) * 3) return -1;
  for (uint8_t i = 0; i < count && i < cap; ++i) {
    out[i].address = pairLe16(p + 2 + i * 3);
    out[i].costs = p[4 + i * 3] & 0x77;
  }
  return count;
}

// Relays of a route record, nearest to the sender first; -1 when malformed.
inline int meshRouteRecord(const uint8_t *p, size_t n, uint16_t *relays, uint8_t cap) {
  if (!p || n < 2 || p[0] != 0x05 || n < 2 + size_t(p[1]) * 2 || p[1] > cap) return -1;
  for (uint8_t i = 0; i < p[1]; ++i) relays[i] = pairLe16(p + 2 + i * 2);
  return p[1];
}

// Zigbee link cost from the received signal strength.
inline uint8_t meshCost(int rssi) {
  return rssi >= -80 ? 1 : rssi >= -86 ? 3 : rssi >= -91 ? 5 : 7;
}

// Broadcast NWK command from the coordinator (short address 0). Returns the
// frame length without PHY length and FCS, or 0 when it does not fit.
inline size_t meshBroadcastFrame(uint8_t *b, size_t cap, uint16_t pan, uint16_t destination,
                                 uint8_t radius, uint8_t mac, uint8_t nwk, const uint8_t ieee[8],
                                 const uint8_t *payload, size_t length) {
  if (!b || !ieee || !payload || 25 + length > cap || 25 + length > 125) return 0;
  size_t p = 0;
  auto le = [&](uint16_t v) { b[p++] = v; b[p++] = v >> 8; };
  le(0x8841); b[p++] = mac; le(pan); le(0xFFFF); le(0);
  le(0x1009); le(destination); le(0); b[p++] = radius; b[p++] = nwk;
  memcpy(b + p, ieee, 8); p += 8;
  memcpy(b + p, payload, length);
  return p + length;
}

// Read request to one inverter with the short NWK header of the original
// controller: 0x0048 lets relays look up a route. With relays it is source
// routed instead (relays[0] is nearest the inverter, the last nearest the ECU).
inline size_t meshReadFrame(uint8_t *b, size_t cap, uint16_t pan, uint16_t hop, uint16_t destination,
                            const uint16_t *relays, uint8_t relayCount, uint8_t mac, uint8_t nwk,
                            uint8_t aps, const uint8_t ecu[6], uint8_t command) {
  const size_t need = 17 + (relayCount ? 2 + relayCount * 2 : 0) + 8 + 19;
  if (!b || !ecu || need > cap || (relayCount && !relays) || !pairValidAddress(destination)) return 0;
  size_t p = 0;
  auto le = [&](uint16_t v) { b[p++] = v; b[p++] = v >> 8; };
  le(0x8861); b[p++] = mac; le(pan); le(relayCount ? relays[relayCount - 1] : hop); le(0);
  le(relayCount ? 0x0408 : 0x0048); le(destination); le(0); b[p++] = 15; b[p++] = nwk;
  if (relayCount) {
    b[p++] = relayCount; b[p++] = relayCount - 1;
    for (uint8_t i = 0; i < relayCount; ++i) le(relays[i]);
  }
  b[p++] = 0; b[p++] = 0x14; le(0x0006); le(0x0F05); b[p++] = 0x14; b[p++] = aps;
  memcpy(b + p, ecu, 6); p += 6;
  const uint8_t body[] = {0xFB, 0xFB, 6, command, 0, 0, 0, 0, 0, 0, uint8_t(6 + command), 0xFE, 0xFE};
  memcpy(b + p, body, sizeof(body));
  return p + sizeof(body);
}
