/*
 * APsystems native ESP32-C6 802.15.4 transport.
 *
 * The application continues to create the original ZNP AF_DATA_REQUEST hex
 * envelopes. This file decodes those envelopes, emits the equivalent raw
 * MAC/NWK/APS frames, acknowledges APsystems' fragmented APS responses, and
 * places reassembled ASDUs in the legacy decoder queue.
 */

#include "POLL_TELEMETRY.h"
#include "QS1_PAIRING.h"
#include "QS1_ROUTING.h"
#include "QS1_MESH.h"
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/semphr.h>

extern uint16_t zbOperationalPan;
bool rawRadioSetPan(uint16_t pan);
void radioTraceObserve(const uint8_t *frame, uint8_t captured,
                       uint8_t channel, int8_t rssi, uint8_t lqi);

// Set by the poll loop for the retry attempt (QS1 direct-poll experiment).
bool apsPollDirectRetry = false;
// Coordinator functions in use (QS1_MESH.h). Console: NETMODE=<0-63>, kept in NVS.
volatile uint8_t meshMode = 0;

namespace {
constexpr uint8_t APS_CHANNEL = 16;
constexpr uint8_t RAW_RX_QUEUE_DEPTH = 24;
constexpr uint8_t RAW_MAX_BLOCKS = 8;
constexpr uint8_t RAW_BLOCK_BYTES = 112;
constexpr uint8_t RAW_REASSEMBLY_SLOTS = YC600_MAX_NUMBER_OF_INVERTERS;

struct ApsRxFrame {
  uint32_t receivedAt;
  uint16_t pan;
  uint16_t cluster;
  uint16_t source;
  uint8_t sourceEp;
  uint8_t destEp;
  int8_t rssi;
  uint8_t lqi;
  uint16_t len;
  uint8_t data[300];
};

struct RawRxFrame {
  uint32_t receivedAt;
  uint8_t captured;
  uint8_t channel;
  int8_t rssi;
  uint8_t lqi;
  uint8_t bytes[128];
};

struct RawReassembly {
  bool active;
  uint16_t pan;
  uint16_t macSource;
  uint16_t nwkSource;
  uint16_t cluster;
  uint16_t profile;
  uint8_t destEp;
  uint8_t sourceEp;
  uint8_t counter;
  uint8_t totalBlocks;
  uint8_t receivedMask;
  int8_t rssi;
  uint8_t lqi;
  uint8_t lengths[RAW_MAX_BLOCKS];
  uint8_t blocks[RAW_MAX_BLOCKS][RAW_BLOCK_BYTES];
  uint32_t updatedAt;
  uint32_t receivedAt;
};

QueueHandle_t apsRxQueue = nullptr;
QueueHandle_t rawRxQueue = nullptr;
SemaphoreHandle_t rawTxMutex = nullptr;
SemaphoreHandle_t rawTxDone = nullptr;
TaskHandle_t rawWorkerHandle = nullptr;
RawReassembly rawSessions[RAW_REASSEMBLY_SLOTS] = {};
volatile bool rawTxSucceeded = false;
volatile int rawTxFailure = 0;
volatile int apsExpectedWhich = -1;
bool rawRadioStarted = false;
bool rawPromiscuous = false;
uint16_t rawCurrentPan = 0xFFFF;
uint8_t rawMacSequence = 0;
uint8_t rawNwkSequence = 0;
uint8_t rawApsCounter = 0;
uint8_t rawExtendedAddress[8] = {};
uint32_t rawRxDropped = 0;
SemaphoreHandle_t qs1RouteGate = nullptr;
Qs1RouteWindow qs1RouteWindow;
uint32_t qs1NormalRouteAt[YC600_MAX_NUMBER_OF_INVERTERS] = {};
// Next hop toward each QS1, learned from the relay of its latest route request.
uint16_t qs1LastRelay[YC600_MAX_NUMBER_OF_INVERTERS] = {};

// Short address -> 64-bit address, learned from NWK headers that carry the
// sender's IEEE address (route requests, link status). Route replies to a relay
// use it. Only the radio worker task reads or writes this table.
struct NwkIeeeEntry { uint16_t address; uint8_t ieee[8]; };
constexpr uint8_t NWK_IEEE_ENTRIES = 32;
NwkIeeeEntry nwkIeeeCache[NWK_IEEE_ENTRIES] = {};
uint8_t nwkIeeeNext = 0;

static uint8_t hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return 0;
}

static uint8_t hexByte(const char *p) {
  return (hexNibble(p[0]) << 4) | hexNibble(p[1]);
}

static uint16_t hexLe16(const char *p) {
  return (uint16_t)hexByte(p) | ((uint16_t)hexByte(p + 2) << 8);
}

static uint16_t readLe16(const uint8_t *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static void putLe16(uint8_t *out, size_t &pos, uint16_t value) {
  out[pos++] = value & 0xFF;
  out[pos++] = value >> 8;
}

static void appendHex(char *out, size_t cap, const uint8_t *data, size_t len) {
  static const char digits[] = "0123456789ABCDEF";
  size_t used = strlen(out);
  for (size_t i = 0; i < len && used + 2 < cap; ++i) {
    out[used++] = digits[data[i] >> 4];
    out[used++] = digits[data[i] & 15];
  }
  out[used] = 0;
}

static bool serialBytesToText(const uint8_t uid[6], char serial[13]) {
  static const char digits[] = "0123456789ABCDEF";
  if (!uid || !serial) return false;
  for (uint8_t i = 0; i < 6; ++i) {
    serial[i * 2] = digits[uid[i] >> 4];
    serial[i * 2 + 1] = digits[uid[i] & 0x0F];
  }
  serial[12] = 0;
  return true;
}

static void nwkIeeeLearn(const uint8_t *b, uint8_t captured) {
  // PHY length, short/short MAC header with PAN compression, then NWK header.
  if (!b || captured < 30 || (size_t)b[0] + 1 != captured) return;
  if ((readLe16(b + 1) & ~uint16_t(0x1030)) != 0x8841) return;
  const uint16_t fcf = readLe16(b + 10);
  if (((fcf >> 2) & 0x0F) != 2 || !(fcf & 0x1000)) return;
  const uint16_t source = readLe16(b + 14);
  if (!pairValidAddress(source)) return;
  const size_t at = 18 + ((fcf & 0x0800) ? 8 : 0);
  if (at + 8 + 2 > captured) return;  // The FCS follows the NWK header.
  for (NwkIeeeEntry &e : nwkIeeeCache) {
    if (e.address == source) { memcpy(e.ieee, b + at, 8); return; }
  }
  NwkIeeeEntry &e = nwkIeeeCache[nwkIeeeNext];
  nwkIeeeNext = (nwkIeeeNext + 1) % NWK_IEEE_ENTRIES;
  e.address = source;
  memcpy(e.ieee, b + at, 8);
}

static bool nwkIeeeLookup(uint16_t address, uint8_t ieee[8]) {
  if (!pairValidAddress(address)) return false;
  for (const NwkIeeeEntry &e : nwkIeeeCache) {
    if (e.address == address) { memcpy(ieee, e.ieee, 8); return true; }
  }
  return false;
}

static bool radioPreference(const char *serial, uint32_t *value, bool write) {
  if (!serial || strlen(serial) != 12) return false;
  Preferences radioPrefs;
  if (!radioPrefs.begin("apsradio", !write)) return false;
  bool saved = false;
  if (write) saved = radioPrefs.putUInt(serial, *value) == sizeof(*value);
  else *value = radioPrefs.getUInt(serial, 0);
  radioPrefs.end();
  return write ? saved : *value != 0;
}

// What is known about the route to each inverter. The radio worker writes it and
// the poll loop reads it, both under meshMux.
struct MeshNode {
  uint16_t address, nextHop;                      // 0 = unknown
  uint32_t heardAt, routeAt, statusAt, recordAt;  // millis()|1, 0 = never
  int8_t rssi;
  uint8_t costToUs;                               // how well it hears the ECU, 1-7
  bool listsUs;
  uint8_t linkCount, relayCount;
  MeshLink links[MESH_MAX_LINKS];
  uint16_t relays[MESH_MAX_RELAYS];
  uint16_t asked, answered, tries, noAck, discoveries, routeReplies;
};
MeshNode meshNodes[YC600_MAX_NUMBER_OF_INVERTERS] = {};
portMUX_TYPE meshMux = portMUX_INITIALIZER_UNLOCKED;
uint8_t meshRequestId = 0;
uint32_t meshStatusSentAt = 0, meshManySentAt = 0, meshAdoptAt = 0;
uint16_t meshStatusSent = 0, meshManySent = 0, meshSendFailed = 0;
uint16_t meshFaults = 0, meshFaultAddress = 0, meshFaultFrom = 0;
uint8_t meshFaultCode = 0;

bool meshRouteLost = false;  // a relay reported that it could not reach the ECU

// Wi-Fi and the inverters share one radio. By default ordinary reception has the
// lowest priority and only gets the time Wi-Fi leaves over, so replies are lost.
void coexAckPriority(ieee802154_coex_event_t) __asm__("esp_coex_ieee802154_ack_pti_set");  // its header lacks extern "C"
static void meshRadioPriority(bool replyDue) {
  esp_ieee802154_coex_config_t c;
  c.idle = IEEE802154_IDLE; c.txrx = IEEE802154_LOW; c.txrx_at = IEEE802154_MIDDLE;  // driver defaults
  // Idle listening keeps its low priority outside a reply window: raising it all
  // the time knocked the ECU off Wi-Fi.
  if (meshMode & MESH_RADIO_FIRST) { c.txrx = IEEE802154_HIGH; c.txrx_at = IEEE802154_HIGH; }
  if (replyDue && (meshMode & MESH_LISTEN_FIRST)) c.idle = IEEE802154_HIGH;
  esp_ieee802154_set_coex_config(c);
  coexAckPriority(meshMode & MESH_RADIO_FIRST ? IEEE802154_HIGH : IEEE802154_MIDDLE);
}

static int meshSlotByUid(const uint8_t *uid) {
  uint8_t serial[6];
  for (int i = 0; i < inverterCount; ++i)
    if (pairSerialBytes(Inv_Prop[i].invSerial, serial) && !memcmp(serial, uid, 6)) return i;
  return -1;
}

static MeshNode meshCopy(int which) {
  portENTER_CRITICAL(&meshMux);
  MeshNode copy = meshNodes[which];
  portEXIT_CRITICAL(&meshMux);
  return copy;
}

// Call with meshMux held.
static MeshNode *meshByAddress(uint16_t address) {
  if (!pairValidAddress(address)) return nullptr;
  for (MeshNode &n : meshNodes) if (n.address == address) return &n;
  return nullptr;
}

// Call with meshMux held. A new short address makes the old routes worthless.
static void meshSetAddress(MeshNode &n, uint16_t address) {
  if (n.address == address) return;
  n.address = address;
  n.nextHop = 0; n.routeAt = 0; n.relayCount = 0; n.recordAt = 0;
}

static void meshObserve(const RawRxFrame &f) {
  NwkCommand c;
  const bool command = nwkHeader(f.bytes, f.captured, 1, c);
  if ((!command && !nwkHeader(f.bytes, f.captured, 0, c)) || c.pan != zbOperationalPan) return;
  const int slot = c.ieee && c.ieee[0] == 0xFF && c.ieee[1] == 0xFF ? meshSlotByUid(c.ieee + 2) : -1;
  const uint32_t now = f.receivedAt | 1;
  bool newAddress = false, firstStatus = false;
  portENTER_CRITICAL(&meshMux);
  if (slot >= 0 && pairValidAddress(c.source)) {
    newAddress = meshNodes[slot].address != c.source;
    meshSetAddress(meshNodes[slot], c.source);
  }
  if (MeshNode *near = meshByAddress(c.macSource)) { near->heardAt = now; near->rssi = f.rssi; }
  if (command) {
    MeshNode *from = slot >= 0 ? &meshNodes[slot] : meshByAddress(c.source);
    if (c.payload[0] == 0x08 && from && c.source == c.macSource) {
      const int count = meshLinkStatus(c.payload, c.length, from->links, MESH_MAX_LINKS);
      if (count >= 0) {
        firstStatus = !from->statusAt;
        from->linkCount = min(count, (int)MESH_MAX_LINKS);
        from->statusAt = now;
        from->listsUs = false; from->costToUs = 0;
        for (uint8_t i = 0; i < from->linkCount; ++i)
          if (from->links[i].address == 0) { from->listsUs = true; from->costToUs = from->links[i].costs & 7; }
      }
    } else if (c.payload[0] == 0x02 && c.length >= 8 && c.macDestination == 0 && pairLe16(c.payload + 3) == 0) {
      if (MeshNode *target = meshByAddress(pairLe16(c.payload + 5))) {
        target->nextHop = c.macSource; target->routeAt = now; ++target->routeReplies;
      }
    } else if (c.payload[0] == 0x05 && from && c.macDestination == 0 && c.destination == 0) {
      const int count = meshRouteRecord(c.payload, c.length, from->relays, MESH_MAX_RELAYS);
      if (count >= 0) {
        from->relayCount = count; from->recordAt = now;
        from->nextHop = c.macSource; from->routeAt = now;
      }
    } else if (c.payload[0] == 0x03 && c.length >= 4 && c.macDestination == 0) {
      ++meshFaults; meshFaultCode = c.payload[1];
      if (meshFaultCode == 0x0C) meshRouteLost = true;
      meshFaultAddress = pairLe16(c.payload + 2); meshFaultFrom = c.source;
    }
  }
  portEXIT_CRITICAL(&meshMux);
  if (newAddress || firstStatus) {
    char line[112];
    snprintf(line, sizeof(line), "mesh inverter=%d addr=0x%04X via=0x%04X rssi=%d %s",
             slot, c.source, c.macSource, f.rssi, firstStatus ? "first link status" : "address seen");
    diagnosticsAppend(String(line));
  }
}

// A telemetry reply shows the path the inverter used to reach the ECU.
static void meshReplyFrom(uint16_t pan, uint16_t source, uint16_t macSource,
                          const uint8_t *asdu, size_t length) {
  if (pan != zbOperationalPan || length < 6 || !pairValidAddress(source)) return;
  const int slot = meshSlotByUid(asdu);
  if (slot < 0) return;
  portENTER_CRITICAL(&meshMux);
  meshSetAddress(meshNodes[slot], source);
  if (pairValidAddress(macSource)) { meshNodes[slot].nextHop = macSource; meshNodes[slot].routeAt = millis() | 1; }
  portEXIT_CRITICAL(&meshMux);
}

static bool radioTransmit(const uint8_t *frame, size_t bytes, bool cca,
                          const char *reason) {
  if (!rawRadioStarted || !frame || bytes < 4 || bytes > 125 ||
      !rawTxMutex || !rawTxDone) return false;
  if (xSemaphoreTake(rawTxMutex, pdMS_TO_TICKS(500)) != pdTRUE) {
    pollDiagnosticsCount(PD_TX_FAIL);
    diagnosticsAppend(String("802.15.4 TX busy: ") + reason);
    return false;
  }

  static uint8_t txFrame[128];
  memset(txFrame, 0, sizeof(txFrame));
  txFrame[0] = (uint8_t)(bytes + 2);  // PHY length includes hardware FCS.
  memcpy(txFrame + 1, frame, bytes);
  esp_err_t start = ESP_OK;
  bool completed = false;
  bool ok = false;
  uint8_t attempts = 0;
  uint8_t noAckRetries = 0;
  // Wi-Fi and 802.15.4 share the C6 RF path. A coexistence or CCA rejection
  // is transient, so retry locally instead of dropping an APS command/ACK.
  for (attempts = 1; attempts <= 12 && !ok; ++attempts) {
    while (xSemaphoreTake(rawTxDone, 0) == pdTRUE) {}
    rawTxSucceeded = false;
    rawTxFailure = 0;
    start = esp_ieee802154_transmit(txFrame, cca);
    completed = start == ESP_OK &&
                xSemaphoreTake(rawTxDone, pdMS_TO_TICKS(160)) == pdTRUE;
    ok = completed && rawTxSucceeded;
    if (ok) break;
    if (start == ESP_OK && completed && rawTxFailure == ESP_IEEE802154_TX_ERR_CCA_BUSY) pollDiagnosticsCount(PD_CCA);
    if (start == ESP_OK && completed && rawTxFailure == ESP_IEEE802154_TX_ERR_COEXIST) pollDiagnosticsCount(PD_COEX);
    bool transient = start == ESP_OK && completed &&
        (rawTxFailure == ESP_IEEE802154_TX_ERR_CCA_BUSY ||
         rawTxFailure == ESP_IEEE802154_TX_ERR_COEXIST);
    // An unacknowledged unicast is resent up to macMaxFrameRetries (3) times,
    // as a Zigbee MAC does. The raw ESP-IDF driver leaves that to the caller.
    if (!transient && start == ESP_OK && completed && noAckRetries < 3 &&
        (rawTxFailure == ESP_IEEE802154_TX_ERR_NO_ACK ||
         rawTxFailure == ESP_IEEE802154_TX_ERR_INVALID_ACK)) {
      ++noAckRetries;
      transient = true;
    }
    if (!transient) break;
    vTaskDelay(pdMS_TO_TICKS(3 + attempts * 2));
  }
  if (!ok) {
    pollDiagnosticsCount(PD_TX_FAIL);
    char line[144];
    snprintf(line, sizeof(line), "802.15.4 TX %s failed start=%s done=%u reason=%d%s no_ack_retries=%u",
             reason ? reason : "frame", esp_err_to_name(start), completed,
             rawTxFailure, rawTxFailure == ESP_IEEE802154_TX_ERR_NO_ACK ? " (no ack)" : "",
             noAckRetries);
    diagnosticsAppend(String(line));
  } else if (attempts > 1) {
    char line[128];
    snprintf(line, sizeof(line), "802.15.4 TX %s succeeded after %u attempts (no_ack_retries=%u)",
             reason ? reason : "frame", attempts, noAckRetries);
    diagnosticsAppend(String(line));
  }
  xSemaphoreGive(rawTxMutex);
  return ok;
}

static bool sendApsAck(uint16_t pan, uint16_t macDestination,
                       uint16_t nwkDestination, uint8_t originalDestEp,
                       uint8_t originalSourceEp, uint16_t cluster,
                       uint16_t profile, uint8_t apsCounter,
                       uint8_t fragmentation, uint8_t blockNumber) {
  uint8_t frame[64] = {};
  size_t p = 0;
  frame[p++] = 0x61;  // Data, PAN compressed, MAC ACK requested.
  frame[p++] = 0x88;  // Short destination and short source.
  frame[p++] = ++rawMacSequence;
  putLe16(frame, p, pan);
  putLe16(frame, p, macDestination);
  putLe16(frame, p, 0x0000);

  putLe16(frame, p, 0x0008);  // NWK data, Zigbee protocol version 2.
  putLe16(frame, p, nwkDestination);
  putLe16(frame, p, 0x0000);
  frame[p++] = 0x0F;
  frame[p++] = ++rawNwkSequence;

  frame[p++] = fragmentation ? 0x82 : 0x02;  // Extended header only for fragmented ACKs.
  frame[p++] = originalSourceEp;
  putLe16(frame, p, cluster);
  putLe16(frame, p, profile);
  frame[p++] = originalDestEp;
  frame[p++] = apsCounter;
  if (fragmentation) {
  frame[p++] = fragmentation;
  frame[p++] = blockNumber;
  frame[p++] = 0xFF;  // Window size one: received block plus unused bits.

  }
  rawRadioSetPan(pan);
  bool ok = radioTransmit(frame, p, true, "APS fragment ACK");
  if (!ok) pollDiagnosticsCount(PD_ACK_FAIL);
  char line[144];
  snprintf(line, sizeof(line),
           "APS fragment ACK pan=0x%04X dst=0x%04X ctr=%u block=%u result=%s",
           pan, nwkDestination, apsCounter, blockNumber, ok ? "OK" : "FAILED");
  diagnosticsAppend(String(line));
  return ok;
}

static RawReassembly *sessionFor(uint16_t pan, uint16_t source,
                                 uint8_t counter, uint16_t cluster,
                                 bool create) {
  RawReassembly *available = nullptr;
  RawReassembly *oldest = nullptr;
  const uint32_t now = millis();
  for (RawReassembly &s : rawSessions) {
    if (s.active && s.pan == pan && s.nwkSource == source &&
        s.counter == counter && s.cluster == cluster) return &s;
    if (!s.active) available = &s;
    else if (!oldest || uint32_t(now - s.updatedAt) > uint32_t(now - oldest->updatedAt))
      oldest = &s;
  }
  if (!create) { pollDiagnosticsCount(PD_FRAGMENT_MISS); return nullptr; }
  // Preserve unfinished responses whenever a free buffer exists.
  if (available) oldest = available;
  if (oldest->active) pollDiagnosticsCount(PD_FRAGMENT_EVICT);
  memset(oldest, 0, sizeof(*oldest));
  oldest->active = true;
  oldest->pan = pan;
  oldest->nwkSource = source;
  oldest->counter = counter;
  oldest->cluster = cluster;
  oldest->updatedAt = millis();
  return oldest;
}

static void deliverAsdu(RawReassembly *session) {
  if (!session || !apsRxQueue) return;
  ApsRxFrame complete = {};
  complete.receivedAt = session->receivedAt;
  complete.pan = session->pan;
  complete.cluster = session->cluster;
  complete.source = session->nwkSource;
  complete.sourceEp = session->sourceEp;
  complete.destEp = session->destEp;
  complete.rssi = session->rssi;
  complete.lqi = session->lqi;
  for (uint8_t block = 0; block < session->totalBlocks; ++block) {
    size_t room = sizeof(complete.data) - complete.len;
    size_t take = min(room, (size_t)session->lengths[block]);
    memcpy(complete.data + complete.len, session->blocks[block], take);
    complete.len += take;
  }
  if (pairTransportAsdu(complete.pan,complete.source,complete.cluster,complete.data,complete.len,complete.receivedAt)) {
    session->active=false; return;
  }
  // A stale fragment session must not escape the pairing owner.
  if (pairReceiveActive()) { session->active=false; return; }
  if (complete.len >= 6) {
    char serial[13];
    serialBytesToText(complete.data, serial);
    uint32_t peer = ((uint32_t)session->pan << 16) | session->nwkSource;
    if (!pairReceiveActive()) radioPreference(serial, &peer, true);
    char line[160];
    snprintf(line, sizeof(line),
             "APS reassembled serial=%s pan=0x%04X src=0x%04X blocks=%u len=%u",
             serial, session->pan, session->nwkSource, session->totalBlocks,
             complete.len);
    diagnosticsAppend(String(line));
  }
  if (xQueueSend(apsRxQueue, &complete, 0) != pdTRUE) pollDiagnosticsCount(PD_APP_DROP);
  else pollDiagnosticsCount(PD_DELIVERED);
  session->active = false;
}

static void processApsFrame(const RawRxFrame &rx) {
  if (pairReceiveActive() && !pairTransportAcceptFrame(rx.bytes,rx.captured,rx.receivedAt)) return;
  const uint8_t *b = rx.bytes;
  if (rx.captured < 29 || b[0] > 127 || (size_t)b[0] + 1 != rx.captured) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }
  uint8_t phyLength = b[0];
  size_t end = phyLength > 2 ? min((size_t)rx.captured, (size_t)phyLength - 1U) : 0;
  if (end < 28) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }

  // Current APsystems frames use compressed short/short MAC addressing.
  uint16_t macFcf = readLe16(b + 1);
  if ((macFcf & ~uint16_t(0x1030)) != 0x8841) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }
  uint16_t pan = readLe16(b + 4);
  uint16_t macDestination = readLe16(b + 6);
  uint16_t macSource = readLe16(b + 8);
  if (macDestination != 0x0000 && macDestination != 0xFFFF) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }

  size_t p = 10;
  uint16_t nwkFcf = readLe16(b + p);
  if ((nwkFcf & 0x0003) != 0 || ((nwkFcf >> 2) & 0x0F) != 2 ||
      (nwkFcf & 0x0200)) { pollDiagnosticsCount(PD_PARSE_REJECT); return; } // No Zigbee NWK-security decoder.
  uint16_t nwkDestination = readLe16(b + p + 2);
  uint16_t nwkSource = readLe16(b + p + 4);
  pollDiagnosticsRaw(pan, nwkSource);
  p += 8;
  if (nwkFcf & 0x0800) p += 8;
  if (nwkFcf & 0x1000) p += 8;
  if (nwkFcf & 0x0100) p += 1;
  if (nwkFcf & 0x0400) {
    if (p + 2 > end) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }
    p += 2 + (size_t)b[p] * 2;
  }
  if (nwkDestination != 0x0000 || p + 8 > end) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }

  uint8_t apsFcf = b[p++];
  if ((apsFcf & 0x23) != 0) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }  // APS data only.
  uint8_t delivery = (apsFcf >> 2) & 0x03;
  if (delivery != 0) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }         // Inverter replies are unicast.
  uint8_t destEp = b[p++];
  uint16_t cluster = readLe16(b + p); p += 2;
  uint16_t profile = readLe16(b + p); p += 2;
  uint8_t sourceEp = b[p++];
  uint8_t counter = b[p++];
  if (profile != 0x0F05 || destEp != 0x14) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }

  uint8_t fragmentation = 0;
  uint8_t blockField = 0;
  if (apsFcf & 0x80) {
    if (p + 2 > end) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }
    fragmentation = b[p++] & 0x03;
    if (fragmentation) blockField = b[p++];
  }
  size_t payloadLength = end > p ? end - p : 0;

  // Short pairing replies have already reached the dedicated raw matcher.
  // They are plaintext control traffic, never encrypted telemetry.
  if (!fragmentation && cluster == 0x0101 && sourceEp == 0x14 &&
      payloadLength == 8) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }

  if (!fragmentation) {
    if (!payloadLength || payloadLength > 300 || !apsRxQueue) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }
    ApsRxFrame frame = {};
    frame.receivedAt = rx.receivedAt;
    frame.pan = pan;
    frame.cluster = cluster;
    frame.source = nwkSource;
    frame.sourceEp = sourceEp;
    frame.destEp = destEp;
    frame.rssi = rx.rssi;
    frame.lqi = rx.lqi;
    frame.len = payloadLength;
    memcpy(frame.data, b + p, payloadLength);
    if (cluster == 0x0106) meshReplyFrom(pan, nwkSource, macSource, frame.data, payloadLength);
    if (pairTransportAsdu(frame.pan,frame.source,frame.cluster,frame.data,frame.len,frame.receivedAt)) {
      if (apsFcf & 0x40) sendApsAck(pan,macSource,nwkSource,destEp,sourceEp,cluster,profile,counter,0,0);
      return;
    }
    if (pairReceiveActive()) return;
    if (apsFcf & 0x40) pollDiagnosticsCount(PD_UNFRAGMENTED_ACK_REQUEST);
    if (xQueueSend(apsRxQueue, &frame, 0) != pdTRUE) pollDiagnosticsCount(PD_APP_DROP);
    else pollDiagnosticsCount(PD_DELIVERED);
    return;
  }

  uint8_t blockNumber = fragmentation == 1 ? 0 : blockField;
  uint8_t totalBlocks = fragmentation == 1 ? blockField : 0;
  if (blockNumber >= RAW_MAX_BLOCKS || payloadLength > RAW_BLOCK_BYTES) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }
  RawReassembly *session = sessionFor(pan, nwkSource, counter, cluster,
                                      fragmentation == 1);
  if (!session) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }
  if (fragmentation == 1) {
    if (!totalBlocks || totalBlocks > RAW_MAX_BLOCKS) {
      session->active = false;
      pollDiagnosticsCount(PD_PARSE_REJECT);
      return;
    }
    session->totalBlocks = totalBlocks;
    session->macSource = macSource;
    session->profile = profile;
    session->destEp = destEp;
    session->sourceEp = sourceEp;
  }
  if (!session->totalBlocks || blockNumber >= session->totalBlocks) { pollDiagnosticsCount(PD_PARSE_REJECT); return; }
  if (!(session->receivedMask & (1U << blockNumber))) {
    // Preserve the weakest fragment's radio metadata. A reassembled APS
    // response is only as reliable as its weakest received fragment.
    if (!session->receivedMask) {
      session->receivedAt = rx.receivedAt;
      session->rssi = rx.rssi;
      session->lqi = rx.lqi;
    } else {
      session->rssi = min(session->rssi, rx.rssi);
      session->lqi = min(session->lqi, rx.lqi);
    }
    memcpy(session->blocks[blockNumber], b + p, payloadLength);
    session->lengths[blockNumber] = payloadLength;
    session->receivedMask |= 1U << blockNumber;
  }
  session->updatedAt = millis();

  sendApsAck(pan, macSource, nwkSource, destEp, sourceEp, cluster, profile,
             counter, fragmentation, blockNumber);
  uint8_t wantedMask = (1U << session->totalBlocks) - 1U;
  if ((session->receivedMask & wantedMask) == wantedMask) deliverAsdu(session);
}

static bool processQs1Route(const RawRxFrame &frame) {
  Qs1RouteRequest request;
  if (frame.channel != APS_CHANNEL || !qs1RouteRequest(frame.bytes, frame.captured, request) ||
      !qs1RouteGate || xSemaphoreTake(qs1RouteGate, 0) != pdTRUE) return false;
  bool allowed=false;
  uint16_t pan=rawCurrentPan;
  int slot=-1; const char *peerState="-";
  uint8_t ecu[6]={};
  if (qs1RouteWindow.active) {
    allowed=qs1RouteWindow.accept(request,frame.receivedAt,millis());
    pan=qs1RouteWindow.pan; memcpy(ecu,qs1RouteWindow.ecu,6);
  } else if (!pairReceiveActive() && !rawPromiscuous) {
    // Normal operation answers any configured QS1 on the current PAN, as the
    // original ECU's coordinator did; a saved peer is no longer required.
    for (int i=0;i<inverterCount;++i) {
      uint8_t uid[6]; uint16_t savedPan=0,savedSource=0;
      if (Inv_Prop[i].invType!=1 || !pairSerialBytes(Inv_Prop[i].invSerial,uid) ||
          memcmp(uid,request.serial,6) || request.pan!=pan) continue;
      slot=i;
      if (pairValidAddress(request.sender)) qs1LastRelay[i]=request.sender;
      peerState=!apsRadioLoadPeer(Inv_Prop[i].invSerial,&savedPan,&savedSource) ? "none" :
                (savedPan==pan && savedSource==request.source) ? "match" : "differs";
      if (qs1NormalRouteAt[i] && millis()-qs1NormalRouteAt[i]<500) break;
      char text[13]; ECU_REVERSE().toCharArray(text,sizeof(text));
      allowed=apsSerialToBcd(text,ecu);
      if (allowed) qs1NormalRouteAt[i]=millis();
      break;
    }
  }
  char line[208];
  char serialText[13];
  snprintf(serialText,sizeof(serialText),"%02X%02X%02X%02X%02X%02X",request.serial[0],request.serial[1],
           request.serial[2],request.serial[3],request.serial[4],request.serial[5]);
  if (allowed && pan==rawCurrentPan) {
    uint8_t reply[64];
    uint8_t relayIeee[8];
    const bool viaRelay = request.pan==pan && request.sender!=request.source;
    const bool relayKnown = viaRelay && nwkIeeeLookup(request.sender,relayIeee);
    size_t n=qs1RouteReply(reply,sizeof(reply),request,pan,ecu,++rawMacSequence,++rawNwkSequence,
                           relayKnown ? relayIeee : nullptr);
    bool sent=n && radioTransmit(reply,n,true,"QS1 route reply");
    snprintf(line,sizeof(line),"QS1 route src=%04X relay=%04X rx_pan=%04X reply_pan=%04X reply_to=%04X%s request=%u serial=%s slot=%d peer=%s result=%s",
             request.source,request.sender,request.pan,pan,viaRelay?request.sender:request.source,
             viaRelay ? (relayKnown ? " (relay, ieee known)" : " (relay, no ieee)") : "",
             request.request,serialText,slot+1,peerState,sent?"sent":"TX-failed");
  } else {
    snprintf(line,sizeof(line),"QS1 route src=%04X relay=%04X rx_pan=%04X request=%u serial=%s slot=%d result=not-answered",
             request.source,request.sender,request.pan,request.request,serialText,slot+1);
  }
  diagnosticsAppend(String(line));
  xSemaphoreGive(qs1RouteGate);
  // Requests on the broadcast PAN were never decoded before; keep passing them
  // on so the pairing trace still records them.
  return request.pan != 0xFFFF;
}

static void rawWorker(void *) {
  RawRxFrame frame;
  for (;;) {
    if (xQueueReceive(rawRxQueue, &frame, portMAX_DELAY) == pdTRUE) {
      if (frame.channel == APS_CHANNEL) nwkIeeeLearn(frame.bytes, frame.captured);
      if (frame.channel == APS_CHANNEL) meshObserve(frame);
      if (processQs1Route(frame)) continue;
      pollDiagnosticsCount(PD_RX);
      pairTransportObserve(frame.bytes,frame.captured,frame.receivedAt);
      radioTraceObserve(frame.bytes, frame.captured, frame.channel,
                        frame.rssi, frame.lqi, frame.receivedAt);
      processApsFrame(frame);
    }
  }
}

// Power control has no target serial in its ASDU: broadcast delivery can
// change every compatible inverter on the PAN. Include both readback commands.
static bool isPowerControl(uint16_t cluster, const uint8_t *asdu, size_t length) {
  return cluster == 0x0006 && length >= 11 &&
      asdu[6] == 0xFB && asdu[7] == 0xFB && asdu[8] == 0x06 &&
      ((asdu[9] == 0xAA && asdu[10] == 0x27) ||
       (asdu[9] == 0x1C && asdu[10] == 0x8C) || asdu[9] == 0xDE);
}

static bool submitRawAps(uint16_t requestedDestination, uint8_t dstEp,
                         uint8_t srcEp, uint16_t cluster,
                         const uint8_t *asdu, uint16_t asduLength,
                         uint8_t radius, uint8_t options) {
  int which = requestedDestination == 0xFFFF
                  ? -1 : apsFindInverter(requestedDestination, nullptr);
  const bool directed = isPowerControl(cluster, asdu, asduLength);
  uint16_t destination = 0xFFFF;
  uint16_t macDestination = 0xFFFF;
  uint16_t pan = rawCurrentPan;
  // Experiment: a QS1 poll retry goes directly to the inverter's saved address.
  bool qs1Direct = false;
  if (!directed && apsPollDirectRetry && which >= 0 && Inv_Prop[which].invType == 1 &&
      cluster == 0x0006 && asduLength >= 10 && asdu[6] == 0xFB && asdu[7] == 0xFB &&
      asdu[9] == 0xBB) {
    uint32_t peer = 0;
    if (radioPreference(Inv_Prop[which].invSerial, &peer, false) &&
        (peer >> 16) && (peer >> 16) != 0xFFFF && pairValidAddress(peer & 0xFFFF)) {
      qs1Direct = true;
      destination = peer & 0xFFFF;
      macDestination = pairValidAddress(qs1LastRelay[which]) ? qs1LastRelay[which] : destination;
    }
  }
  if (directed) {
    // Legacy short IDs alone are not unique across PANs. Refuse ambiguity.
    int matches = 0;
    for (int i = 0; i < inverterCount; ++i) {
      if (strlen(Inv_Prop[i].invID) == 4 &&
          hexLe16(Inv_Prop[i].invID) == requestedDestination) ++matches;
    }
    uint32_t peer = 0;
    if (which < 0 || matches != 1 ||
        !radioPreference(Inv_Prop[which].invSerial, &peer, false) ||
        (peer >> 16) == 0 || (peer >> 16) == 0xFFFF ||
        !pairValidAddress(peer & 0xFFFF)) {
      diagnosticsAppend("power control rejected: missing or ambiguous radio peer");
      return false;
    }
    for (int i = 0; i < inverterCount; ++i) {
      uint32_t other = 0;
      if (i != which && radioPreference(Inv_Prop[i].invSerial, &other, false) &&
          other == peer) {
        diagnosticsAppend("power control rejected: duplicate radio peer");
        return false;
      }
    }
    destination = peer & 0xFFFF;
    macDestination = destination;
    pan = peer >> 16;
  }
  apsExpectedWhich = which;

  if (!directed && which >= 0) {
    uint32_t peer = 0;
    if (radioPreference(Inv_Prop[which].invSerial, &peer, false)) {
      pan = peer >> 16;
    } else {
      char line[128];
      snprintf(line, sizeof(line),
               "no learned radio PAN for inverter %d serial=%s", which,
               Inv_Prop[which].invSerial);
      diagnosticsAppend(String(line));
    }
  }
  if (!rawRadioSetPan(pan)) return false;

  uint8_t encrypted[300];
  size_t encryptedLength = 0;
  // Pairing control frames are plaintext even for encrypted inverter models.
  bool useEncryption = cluster == 0x0006 &&
      (which >= 0 ? apsInverterUsesEncryption(which) : apsAllInvertersEncrypted());
  if (useEncryption) {
    if (!apsEncryptOutgoing(which, asdu, asduLength, encrypted,
                            sizeof(encrypted), &encryptedLength, which < 0)) {
      diagnosticsAppend("APS encryption failed");
      return false;
    }
    asdu = encrypted;
    asduLength = encryptedLength;
  }

  uint8_t frame[128] = {};
  size_t p = 0;
  const bool unicast = directed || qs1Direct;
  frame[p++] = unicast ? 0x61 : 0x41;  // Request MAC ACK for unicast.
  frame[p++] = 0x88;
  frame[p++] = ++rawMacSequence;
  putLe16(frame, p, pan);
  putLe16(frame, p, macDestination);
  putLe16(frame, p, 0x0000);

  putLe16(frame, p, 0x1008);  // NWK data with source IEEE address.
  putLe16(frame, p, destination);
  putLe16(frame, p, 0x0000);
  frame[p++] = radius ? radius : 0x0F;
  frame[p++] = ++rawNwkSequence;
  memcpy(frame + p, rawExtendedAddress, sizeof(rawExtendedAddress));
  p += sizeof(rawExtendedAddress);

  frame[p++] = unicast ? 0x00 : 0x08;  // APS unicast / broadcast delivery.
  frame[p++] = dstEp;
  putLe16(frame, p, cluster);
  putLe16(frame, p, 0x0F05);
  frame[p++] = srcEp;
  frame[p++] = ++rawApsCounter;
  if (p + asduLength > sizeof(frame)) return false;
  memcpy(frame + p, asdu, asduLength);
  p += asduLength;

  uint32_t sentAt = millis();
  bool ok = radioTransmit(frame, p, true, "APsystems request");
  if (pairReceiveActive()) pairTraceTx(cluster, asdu, asduLength, sentAt, ok, ok ? 0 : (rawTxFailure ? rawTxFailure : -1));
  char line[176];
  snprintf(line, sizeof(line),
           "APS raw TX pan=0x%04X logical_dst=0x%04X target=%d radio_dst=0x%04X mac_dst=0x%04X%s cluster=0x%04X len=%u opts=0x%02X result=%s",
           pan, requestedDestination, which, destination, macDestination, qs1Direct ? " qs1-direct" : "", cluster, asduLength, options,
           ok ? "OK" : "FAILED");
  diagnosticsAppend(String(line));
  return ok;
}
}  // namespace

// Pairing request: explicit fresh address/PAN; no peer lookup or settings write.
bool apsSendPairingQuery(uint16_t pan, uint16_t source, const uint8_t *asdu,
                           size_t length, int *error) {
  if(error) *error=-1;
  if(!pairReceiveActive() || !pairValidAddress(source) || !asdu || !length || length>64 ||
     !rawRadioSetPan(pan)) return false;
  uint8_t frame[125]={}; size_t p=0;
  uint16_t destination=source;
  frame[p++]=0x61; frame[p++]=0x88; frame[p++]=++rawMacSequence;
  putLe16(frame,p,pan); putLe16(frame,p,destination); putLe16(frame,p,0);
  putLe16(frame,p,0x1008); putLe16(frame,p,destination); putLe16(frame,p,0);
  frame[p++]=15; frame[p++]=++rawNwkSequence;
  memcpy(frame+p,rawExtendedAddress,8); p+=8;
  frame[p++]=0; frame[p++]=0x14; putLe16(frame,p,0x0006);
  putLe16(frame,p,0x0F05); frame[p++]=0x14; frame[p++]=++rawApsCounter;
  memcpy(frame+p,asdu,length); p+=length;
  uint32_t sentAt=millis();
  bool ok=radioTransmit(frame,p,true,"pairing power verification");
  pairTraceTx(0x0006,asdu,length,sentAt,ok,ok?0:(rawTxFailure?rawTxFailure:-1));
  if(error) *error=ok?0:(rawTxFailure?rawTxFailure:-1);
  return ok;
}

uint16_t rawRadioStackHighWaterWords() {
  return rawWorkerHandle ? (uint16_t)uxTaskGetStackHighWaterMark(rawWorkerHandle) : 0;
}

extern "C" void IRAM_ATTR esp_ieee802154_receive_done(
    uint8_t *frame, esp_ieee802154_frame_info_t *info) {
  BaseType_t wake = pdFALSE;
  if (rawRxQueue && frame && info) {
    RawRxFrame copy = {};
    uint8_t count = min((uint16_t)sizeof(copy.bytes),
                        (uint16_t)(frame[0] + 1U));
    copy.receivedAt = millis();
    copy.captured = count;
    copy.channel = info->channel;
    copy.rssi = info->rssi;
    copy.lqi = info->lqi;
    for (uint8_t i = 0; i < count; ++i) copy.bytes[i] = frame[i];
    if (xQueueSendFromISR(rawRxQueue, &copy, &wake) != pdTRUE) {
      ++rawRxDropped;
      pollDiagnosticsRawDrop();
    }
  }
  esp_ieee802154_receive_handle_done(frame);
  if (wake) portYIELD_FROM_ISR();
}

extern "C" void IRAM_ATTR esp_ieee802154_transmit_done(
    const uint8_t *frame, const uint8_t *ack,
    esp_ieee802154_frame_info_t *ackInfo) {
  (void)frame;
  (void)ackInfo;
  if (ack) esp_ieee802154_receive_handle_done(ack);
  rawTxSucceeded = true;
  BaseType_t wake = pdFALSE;
  if (rawTxDone) xSemaphoreGiveFromISR(rawTxDone, &wake);
  if (wake) portYIELD_FROM_ISR();
}

extern "C" void IRAM_ATTR esp_ieee802154_transmit_failed(
    const uint8_t *frame, esp_ieee802154_tx_error_t error) {
  (void)frame;
  rawTxSucceeded = false;
  rawTxFailure = (int)error;
  BaseType_t wake = pdFALSE;
  if (rawTxDone) xSemaphoreGiveFromISR(rawTxDone, &wake);
  if (wake) portYIELD_FROM_ISR();
}

bool apsRadioRememberPeer(const char *serial, uint16_t pan, uint16_t source) {
  uint32_t peer = ((uint32_t)pan << 16) | source;
  return pan != 0 && pan != 0xFFFF && pairValidAddress(source) &&
      radioPreference(serial, &peer, true);
}

bool apsRadioForgetPeer(const char *serial) {
  if (!serial || strlen(serial) != 12) return false;
  Preferences prefs;
  if (!prefs.begin("apsradio", false)) return false;
  bool ok = !prefs.isKey(serial) || prefs.remove(serial);
  prefs.end();
  return ok;
}

bool apsRadioLoadPeer(const char *serial, uint16_t *pan, uint16_t *source) {
  uint32_t peer = 0;
  if (!radioPreference(serial, &peer, false)) return false;
  if (pan) *pan = peer >> 16;
  if (source) *source = peer & 0xFFFF;
  return true;
}

bool rawRadioSetPan(uint16_t pan) {
  esp_err_t a = esp_ieee802154_set_panid(pan);
  esp_err_t b = esp_ieee802154_set_short_address(0x0000);
  if (a == ESP_OK && b == ESP_OK) rawCurrentPan = pan;
  return a == ESP_OK && b == ESP_OK;
}

bool rawRadioSetPromiscuous(bool enabled) {
  esp_err_t result = esp_ieee802154_set_promiscuous(enabled);
  if (result == ESP_OK) rawPromiscuous = enabled;
  return result == ESP_OK;
}

bool rawRadioStart() {
  if (rawRadioStarted) return true;
  meshLoadMode();
  apsRxQueue = xQueueCreate(12, sizeof(ApsRxFrame));
  rawRxQueue = xQueueCreate(RAW_RX_QUEUE_DEPTH, sizeof(RawRxFrame));
  rawTxMutex = xSemaphoreCreateMutex();
  rawTxDone = xSemaphoreCreateBinary();
  if (!qs1RouteGate) qs1RouteGate = xSemaphoreCreateMutex();
  if (!apsRxQueue || !rawRxQueue || !rawTxMutex || !rawTxDone || !qs1RouteGate) return false;

  esp_err_t enabled = esp_ieee802154_enable();
  if (enabled != ESP_OK) return false;
  esp_err_t coexist = esp_coex_wifi_i154_enable();
  esp_ieee802154_set_channel(APS_CHANNEL);
  meshRadioPriority(false);
  // Transmit at the chip's maximum (+20 dBm) instead of relying on the
  // library default: inverters are far from the ECU on this installation.
  const int8_t defaultTxPower = esp_ieee802154_get_txpower();
  const esp_err_t txPowerSet = esp_ieee802154_set_txpower(20);
  const int8_t activeTxPower = esp_ieee802154_get_txpower();
  esp_ieee802154_set_coordinator(true);
  esp_ieee802154_set_rx_when_idle(true);
  rawRadioSetPan(zbOperationalPan);
  rawRadioSetPromiscuous(false);

  if (!settingsRadioAddress(rawExtendedAddress)) return false;
  // Experiment: identify as the original APsystems coordinator did. Its CC2530
  // firmware wrote ZCD_NV_EXTADDR = FFFF + reversed ECU ID (air byte order).
  bool legacyIeee = false;
  {
    char text[13]; uint8_t ecu[6];
    ECU_REVERSE().toCharArray(text, sizeof(text));
    if (apsSerialToBcd(text, ecu)) {
      rawExtendedAddress[0] = 0xFF; rawExtendedAddress[1] = 0xFF;
      memcpy(rawExtendedAddress + 2, ecu, 6);
      legacyIeee = true;
    }
  }
  if (esp_ieee802154_set_extended_address(rawExtendedAddress) != ESP_OK) return false;

  if (xTaskCreate(rawWorker, "aps_raw_radio", 6144, nullptr, 6,
                  &rawWorkerHandle) != pdPASS) return false;
  rawRadioStarted = esp_ieee802154_receive() == ESP_OK;
  char line[240];
  snprintf(line, sizeof(line),
           "native 802.15.4 start channel=%u pan=0x%04X coex=%s txpower=%d dBm (default %d, set %s) ieee=%02X%02X%02X%02X%02X%02X%02X%02X%s result=%s",
           APS_CHANNEL, rawCurrentPan, esp_err_to_name(coexist),
           activeTxPower, defaultTxPower, esp_err_to_name(txPowerSet),
           rawExtendedAddress[0], rawExtendedAddress[1], rawExtendedAddress[2], rawExtendedAddress[3],
           rawExtendedAddress[4], rawExtendedAddress[5], rawExtendedAddress[6], rawExtendedAddress[7],
           legacyIeee ? " (legacy)" : "",
           rawRadioStarted ? "OK" : "FAILED");
  diagnosticsAppend(String(line));
  consoleOut(String(line));
  return rawRadioStarted;
}

bool qs1RoutingBegin(const uint8_t *uid,const uint8_t *ecu,uint16_t pan) {
  if (!qs1RouteGate) qs1RouteGate=xSemaphoreCreateMutex();
  if (!qs1RouteGate || xSemaphoreTake(qs1RouteGate,pdMS_TO_TICKS(1000))!=pdTRUE) return false;
  qs1RouteWindow.begin(uid,ecu,pan,millis());
  xSemaphoreGive(qs1RouteGate); return true;
}

uint16_t qs1RoutingSource() {
  if (!qs1RouteGate || xSemaphoreTake(qs1RouteGate,pdMS_TO_TICKS(1000))!=pdTRUE) return 0;
  uint16_t source=qs1RouteWindow.conflict?0:qs1RouteWindow.source;
  xSemaphoreGive(qs1RouteGate); return source;
}

void qs1RoutingEnd() {
  if (!qs1RouteGate) return;
  // Wait for the worker's last reply before restoring filters or another PAN.
  xSemaphoreTake(qs1RouteGate,portMAX_DELAY);
  qs1RouteWindow.active=false;
  xSemaphoreGive(qs1RouteGate);
}

// Only the QS1 pairing path uses these settings and this packet builder.
bool rawQs1Reception(uint16_t pan, bool unfiltered) {
  if (!rawRadioStarted || !rawTxMutex ||
      xSemaphoreTake(rawTxMutex, pdMS_TO_TICKS(500)) != pdTRUE) return false;
  bool ok = esp_ieee802154_sleep() == ESP_OK;
  ok = ok && rawRadioSetPan(pan) && rawRadioSetPromiscuous(unfiltered);
  ok = ok && esp_ieee802154_set_channel(APS_CHANNEL) == ESP_OK;
  ok = ok && esp_ieee802154_get_panid() == pan &&
       esp_ieee802154_get_promiscuous() == unfiltered &&
       esp_ieee802154_get_channel() == APS_CHANNEL;
  ok = ok && esp_ieee802154_receive() == ESP_OK;
  if (!ok) {
    esp_ieee802154_sleep(); rawRadioStarted = false; zigbeeUp = 0;
    diagnosticsAppend("QS1 radio setup/restore failed; restart required");
  }
  xSemaphoreGive(rawTxMutex);
  return ok;
}

bool apsSendQs1Pairing(uint16_t sourcePan, uint16_t destPan, uint16_t cluster,
                       const uint8_t *data, size_t length, bool repeatOnOperating) {
  uint8_t nwk = ++rawNwkSequence, aps = ++rawApsCounter;
  for (uint8_t copy = 0; copy < (repeatOnOperating ? 2 : 1); ++copy) {
    uint8_t frame[64];
    size_t n = qs1PairingFrame(frame, sizeof(frame), sourcePan, copy ? sourcePan : destPan,
                              cluster, data, length, ++rawMacSequence, nwk, aps, copy ? 13 : 15);
    if (!n) return false;
    uint32_t at = millis();
    rawTxFailure = 0;
    bool ok = radioTransmit(frame, n, true, "QS1 pairing");
    int error = ok ? 0 : (rawTxFailure ? rawTxFailure : -1);
    pairTraceTx(cluster, data, length, at, ok, error);
    if (!ok) return false;
    if (repeatOnOperating && !copy) delay(20);
  }
  return true;
}

// Read-only DC/BB requests, with the short NWK header seen in the older capture.
bool apsSendQs1Read(uint16_t pan, uint16_t destination, const uint8_t ecu[6], uint8_t command, bool extended) {
  if (!pairReceiveActive() || (!pairValidAddress(destination) && destination != 0xFFFF) || !ecu ||
      (command != 0xDC && command != 0xBB)) return false;
  bool broadcast=destination==0xFFFF;
  uint8_t frame[64] = {}; size_t p = 0;
  putLe16(frame,p,broadcast?0x8841:0x8861); frame[p++]=++rawMacSequence;
  putLe16(frame,p,pan); putLe16(frame,p,destination); putLe16(frame,p,0);
  putLe16(frame,p,extended?0x1008:broadcast?0x0008:0x0048); putLe16(frame,p,destination); putLe16(frame,p,0);
  frame[p++]=15; frame[p++]=++rawNwkSequence;
  if (extended) { memcpy(frame+p,rawExtendedAddress,8); p+=8; }
  frame[p++]=broadcast?0x08:0; frame[p++]=0x14; putLe16(frame,p,0x0006);
  putLe16(frame,p,0x0F05); frame[p++]=0x14; frame[p++]=++rawApsCounter;
  memcpy(frame+p,ecu,6); p+=6;
  const uint8_t body[]={0xFB,0xFB,6,command,0,0,0,0,0,0,uint8_t(6+command),0xFE,0xFE};
  memcpy(frame+p,body,sizeof(body)); p+=sizeof(body);
  return radioTransmit(frame,p,true,"QS1 diagnostic read");
}

bool sendZB(char command[]) {
  size_t chars = strlen(command);
  if (chars < 4 || (chars & 1)) return false;

  if (!strncmp(command, "2401", 4) && chars >= 24) {
    const char *p = command + 4;
    uint16_t destination = hexLe16(p); p += 4;
    uint8_t dstEp = hexByte(p); p += 2;
    uint8_t srcEp = hexByte(p); p += 2;
    uint16_t cluster = hexLe16(p); p += 4;
    p += 2;
    uint8_t options = hexByte(p); p += 2;
    uint8_t radius = hexByte(p); p += 2;
    uint8_t length = hexByte(p); p += 2;
    uint8_t payload[300];
    length = min((size_t)length, min(sizeof(payload), strlen(p) / 2));
    for (uint16_t i = 0; i < length; ++i) payload[i] = hexByte(p + 2 * i);
    return submitRawAps(destination, dstEp, srcEp, cluster, payload, length,
                 radius, options);
  }

  if (!strncmp(command, "2402", 4) && chars >= 44) {
    const char *p = command + 4;
    p += 2 + 16;
    uint8_t dstEp = hexByte(p); p += 2;
    p += 4;
    uint8_t srcEp = hexByte(p); p += 2;
    uint16_t cluster = hexLe16(p); p += 4;
    p += 2;
    uint8_t options = hexByte(p); p += 2;
    uint8_t radius = hexByte(p); p += 2;
    // AF_DATA_REQUEST_EXT uses a little-endian uint16 length, unlike
    // AF_DATA_REQUEST's uint8. Consuming only the low byte prepends the
    // high byte (usually 00) to the ASDU and drops its final serial/ECU byte.
    uint16_t length = hexLe16(p); p += 4;
    uint8_t payload[300];
    if (length > sizeof(payload) || length != strlen(p) / 2) {
      diagnosticsAppend("invalid AF_DATA_REQUEST_EXT payload length");
      return false;
    }
    for (uint16_t i = 0; i < length; ++i) payload[i] = hexByte(p + 2 * i);
    apsExpectedWhich = -1;
    return submitRawAps(0xFFFF, dstEp, srcEp, cluster, payload, length,
                 radius, options);
  }
  return false;
}

// Explicit declaration keeps Arduino from generating this before ApsRxFrame.
static void formatApsReply(const ApsRxFrame &f, char *out);
static void formatApsReply(const ApsRxFrame &f, char *out) {
    strcpy(out, "FE0164010064FE034480001400D3");
    char header[80];
    uint8_t length = (uint8_t)min((uint16_t)255, f.len);
    snprintf(header, sizeof(header),
             "FE%02X44810000%02X%02X%02X%02X%02X%02X00%02X000000000000%02X",
             (unsigned)(17 + length), f.cluster & 0xff, f.cluster >> 8,
             f.source & 0xff, f.source >> 8, f.sourceEp, f.destEp, f.lqi,
             length);
    strncat(out, header, CC2530_MAX_SERIAL_BUFFER_SIZE - strlen(out) - 1);
    appendHex(out, CC2530_MAX_SERIAL_BUFFER_SIZE, f.data, length);
}

char *readZB(char out[]) {
  out[0] = 0;
  if (!apsRxQueue) return out;
  uint32_t started = millis();
  while (millis() - started < 3200) {
    ApsRxFrame f = {};
    uint32_t left = 3200 - (millis() - started);
    if (xQueueReceive(apsRxQueue, &f, pdMS_TO_TICKS(left)) != pdTRUE) break;

    uint8_t decoded[300];
    size_t decodedLen = 0;
    int which = -1;
    if (apsDecryptIncoming(f.source, f.data, f.len, decoded, sizeof(decoded),
                           &decodedLen, &which)) {
      memcpy(f.data, decoded, decodedLen);
      f.len = decodedLen;
    } else if (f.len >= 8 && !(f.data[6] == 0xFB && f.data[7] == 0xFB)) {
      pollDiagnosticsCount(PD_DECRYPT_FAIL);
      consoleOut(F("encrypted APS frame could not be decrypted"));
      continue;
    }
    pollDiagnosticsReply(which);
    if (apsExpectedWhich >= 0 && which != apsExpectedWhich) {
      pollDiagnosticsCount(PD_IGNORED);
      char line[96];
      snprintf(line, sizeof(line), "ignoring response for inverter %d while waiting for %d",
               which, (int)apsExpectedWhich);
      diagnosticsAppend(String(line));
      continue;
    }
    qt2CaptureObserve(which, f.data, f.len, f.source, f.cluster, f.rssi, f.lqi);
    if (which >= 0 && which < inverterCount) {
      Inv_Data[which].radioRssi = f.rssi;
      Inv_Data[which].radioLqi = f.lqi;
      Inv_Data[which].sigQ = (float)f.lqi * 100.0F / 255.0F;
      Inv_Data[which].radioMetricsValid = true;
    }

    formatApsReply(f, out);
    readCounter = strlen(out) / 2;
    return out;
  }
  readCounter = 0;
  return out;
}

// An inverter without an ID was treated as unpaired and its replies were thrown
// away. Its serial number in valid traffic on the ECU's own network is proof
// enough, so fill in the ID (low byte first). Needs stateMutex.
static void meshAdoptId(int which, uint16_t source) {
  if (which < 0 || which >= inverterCount || strcmp(Inv_Prop[which].invID, "0000") ||
      !pairValidAddress(source)) return;
  char id[5];
  snprintf(id, sizeof(id), "%02X%02X", source & 0xFF, source >> 8);
  for (int i = 0; i < inverterCount; ++i) if (!strcasecmp(Inv_Prop[i].invID, id)) return;
  strlcpy(Inv_Prop[which].invID, id, sizeof(Inv_Prop[which].invID));
  const bool saved = writeStruct("/Inv_Prop" + String(which) + ".str", which);
  if (!saved) strlcpy(Inv_Prop[which].invID, "0000", sizeof(Inv_Prop[which].invID));
  diagnosticsAppend("mesh ID " + String(id) + (saved ? " saved" : " SAVE FAILED") + " inverter=" + String(which));
}

// Newest short address: seen on the air, else saved, else the inverter's ID.
uint16_t meshAddress(int which) {
  if (which < 0 || which >= inverterCount) return 0;
  const uint16_t seen = meshCopy(which).address;
  if (pairValidAddress(seen)) return seen;
  uint16_t pan = 0, source = 0;
  if (apsRadioLoadPeer(Inv_Prop[which].invSerial, &pan, &source))
    return pan == zbOperationalPan && pairValidAddress(source) ? source : 0;
  if (strlen(Inv_Prop[which].invID) != 4) return 0;
  source = hexLe16(Inv_Prop[which].invID);
  return pairValidAddress(source) ? source : 0;
}

static bool meshBroadcast(uint8_t radius, const uint8_t *payload, size_t length, const char *what) {
  uint8_t frame[125];
  if (!rawRadioSetPan(zbOperationalPan)) return false;
  const size_t n = meshBroadcastFrame(frame, sizeof(frame), zbOperationalPan, 0xFFFC, radius,
                                      ++rawMacSequence, ++rawNwkSequence, rawExtendedAddress, payload, length);
  const bool ok = n && radioTransmit(frame, n, true, what);
  if (!ok) ++meshSendFailed;
  return ok;
}

// Neighbours only build routes through a coordinator that announces them.
static void meshSendLinkStatus() {
  struct { uint16_t address; uint8_t costs; } near[YC600_MAX_NUMBER_OF_INVERTERS];
  uint8_t count = 0;
  const uint32_t now = millis();
  portENTER_CRITICAL(&meshMux);
  for (const MeshNode &n : meshNodes) {
    if (!n.address || !n.heardAt || now - n.heardAt > 60000) continue;
    const uint8_t outgoing = n.statusAt && now - n.statusAt <= 60000 ? n.costToUs : 0;
    uint8_t at = count++;
    for (; at && near[at - 1].address > n.address; --at) near[at] = near[at - 1];
    near[at].address = n.address;
    near[at].costs = meshCost(n.rssi) | (outgoing << 4);
  }
  portEXIT_CRITICAL(&meshMux);
  uint8_t payload[2 + YC600_MAX_NUMBER_OF_INVERTERS * 3] = {0x08, uint8_t(count | 0x60)};
  size_t p = 2;
  for (uint8_t i = 0; i < count; ++i) { putLe16(payload, p, near[i].address); payload[p++] = near[i].costs; }
  if (meshBroadcast(1, payload, p, "link status")) ++meshStatusSent;
}

// Asks the network for a route to one inverter. True when a reply came back.
static bool meshDiscover(int which, uint16_t address) {
  const uint16_t before = meshCopy(which).routeReplies;
  portENTER_CRITICAL(&meshMux);
  meshSetAddress(meshNodes[which], address);
  ++meshNodes[which].discoveries;
  portEXIT_CRITICAL(&meshMux);
  const uint8_t payload[] = {0x01, 0x00, ++meshRequestId, uint8_t(address), uint8_t(address >> 8), 0x00};
  if (!meshBroadcast(30, payload, sizeof(payload), "route request")) return false;
  const uint8_t steps = (meshMode & MESH_LISTEN_FIRST) ? 15 : 40;
  meshRadioPriority(true);
  bool found = false;
  for (uint8_t i = 0; i < steps && !found; ++i) {
    delay(20);
    found = meshCopy(which).routeReplies != before;
  }
  meshRadioPriority(false);
  return found;
}

// Inverters stop answering when their route to the ECU breaks and wait for the
// ECU to renew it, so renew before asking them, not only on a timer.
void meshRenewSoon() { meshRouteLost = true; }

// Coordinator housekeeping, called from the main loop with stateMutex held.
// True when routes were just renewed: give the request time to spread.
bool meshMaintenance() {
  bool renewed = false;
  // Never let the inverter radio lock the owner out: without Wi-Fi for 45 s the
  // radio priorities go back to normal until the mode is set again.
  static uint32_t wifiSeenAt = 0;
  if (WiFi.status() == WL_CONNECTED || !wifiSeenAt) wifiSeenAt = millis() | 1;
  else if ((meshMode & (MESH_RADIO_FIRST | MESH_LISTEN_FIRST)) && millis() - wifiSeenAt > 45000) {
    meshMode = meshMode & ~(MESH_RADIO_FIRST | MESH_LISTEN_FIRST);
    meshRadioPriority(false);
    diagnosticsAppend("Wi-Fi lost for 45 s: inverter radio priority switched off");
  }
  if (!meshMode || !rawRadioStarted || zigbeeUp != 1 || pairReceiveActive() ||
      !Polling || !pollingAllowedNow()) return false;
  const uint32_t now = millis();
  if ((meshMode & MESH_LINK_STATUS) && (!meshStatusSentAt || now - meshStatusSentAt >= 15000)) {
    meshStatusSentAt = now | 1;
    meshSendLinkStatus();
  }
  // Renew early when a relay reports a broken route, as a coordinator does.
  if ((meshMode & MESH_CONCENTRATOR) && (!meshManySentAt || now - meshManySentAt >= (meshRouteLost ? 5000UL : 30000UL))) {
    meshManySentAt = now | 1;
    meshRouteLost = false;
    const uint8_t payload[] = {0x01, 0x08, ++meshRequestId, 0xFC, 0xFF, 0x00};
    if (meshBroadcast(30, payload, sizeof(payload), "many-to-one route request")) { ++meshManySent; renewed = true; }
  }
  if (!meshAdoptAt || now - meshAdoptAt >= 10000) {
    meshAdoptAt = now | 1;
    for (int i = 0; i < inverterCount; ++i)
      if (!strcmp(Inv_Prop[i].invID, "0000")) meshAdoptId(i, meshCopy(i).address);
  }
  return renewed;
}

bool meshCanAsk(int which) {
  return which >= 0 && which < inverterCount && (meshMode & MESH_UNICAST) &&
         Inv_Prop[which].invType == 1 && !apsInverterUsesEncryption(which) && meshAddress(which);
}

// One read request (0xBB power, 0xDC firmware) to one inverter. Each attempt
// takes a different path. True when the first hop confirmed the frame.
bool meshSendRead(int which, uint8_t command, uint8_t attempt) {
  const uint16_t address = meshAddress(which);
  char text[13];
  uint8_t ecu[6];
  ECU_REVERSE().toCharArray(text, sizeof(text));
  if (!address || !apsSerialToBcd(text, ecu)) return false;
  MeshNode n = meshCopy(which);
  bool relayed = attempt == 1 && (meshMode & MESH_SOURCE_ROUTE) && n.recordAt && n.relayCount;
  uint16_t hop = n.nextHop ? n.nextHop : address;
  if (attempt > 1) {
    const bool heard = n.heardAt && millis() - n.heardAt < 120000;
    if (attempt == 2 && heard && (hop != address || relayed)) hop = address;
    else if (meshMode & MESH_DISCOVERY) {
      meshDiscover(which, address);
      n = meshCopy(which);
      hop = n.nextHop ? n.nextHop : address;
    } else if (attempt == 3) hop = address;
  }
  if (!rawRadioSetPan(zbOperationalPan)) return false;
  uint8_t frame[80];
  const size_t size = meshReadFrame(frame, sizeof(frame), zbOperationalPan, hop, address, n.relays,
                                    relayed ? n.relayCount : 0, ++rawMacSequence, ++rawNwkSequence,
                                    ++rawApsCounter, ecu, command);
  apsExpectedWhich = which;
  if (command == 0xBB) meshRadioPriority(true);  // readPollReplies() lowers it again
  const bool ok = size && radioTransmit(frame, size, true, "inverter request");
  portENTER_CRITICAL(&meshMux);
  if (command == 0xBB) ++meshNodes[which].tries;
  if (!ok) ++meshNodes[which].noAck;
  portEXIT_CRITICAL(&meshMux);
  return ok;
}

void meshPollResult(int which, bool answered) {
  if (which < 0 || which >= YC600_MAX_NUMBER_OF_INVERTERS) return;
  portENTER_CRITICAL(&meshMux);
  ++meshNodes[which].asked;
  if (answered) ++meshNodes[which].answered;
  portEXIT_CRITICAL(&meshMux);
}

// Changes the mode at once and restarts the counters, so modes can be compared.
bool meshSetMode(uint8_t mode) {
  portENTER_CRITICAL(&meshMux);
  for (MeshNode &n : meshNodes) n.asked = n.answered = n.tries = n.noAck = n.discoveries = n.routeReplies = 0;
  meshStatusSent = meshManySent = meshSendFailed = meshFaults = 0;
  portEXIT_CRITICAL(&meshMux);
  meshMode = mode;
  meshRadioPriority(false);
  Preferences prefs;
  if (!prefs.begin("meshcfg", false)) return false;
  const bool saved = prefs.putUChar("mode", mode & ~MESH_RADIO_FIRST) == 1;  // an experiment, not kept over a restart
  prefs.end();
  return saved;
}

void meshLoadMode() {
  Preferences prefs;
  if (!prefs.begin("meshcfg", true)) return;  // never set: stay with broadcasts
  meshMode = prefs.getUChar("mode", 0) & ~MESH_RADIO_FIRST;
  prefs.end();
}

String meshReport() {
  const uint32_t now = millis();
  auto age = [&](uint32_t at) { return at ? int((now - at) / 1000) : -1; };
  String out;
  out.reserve(7000);
  char line[240];
  snprintf(line, sizeof(line), "mode=%u uptime=%lu status_sent=%u many_sent=%u send_failed=%u faults=%u last_fault=0x%02X addr=0x%04X from=0x%04X\n",
           meshMode, (unsigned long)(now / 1000), meshStatusSent, meshManySent, meshSendFailed,
           meshFaults, meshFaultCode, meshFaultAddress, meshFaultFrom);
  out += line;
  const esp_ieee802154_coex_config_t coex = esp_ieee802154_get_coex_config();
  out.remove(out.length() - 1);
  snprintf(line, sizeof(line), " wifi_channel=%d wifi_rssi=%d priority=%d/%d/%d raw_dropped=%lu\n", (int)WiFi.channel(),
           (int)WiFi.RSSI(), (int)coex.idle, (int)coex.txrx, (int)coex.txrx_at, (unsigned long)rawRxDropped);
  out += line;
  out += pollingRoundReport();
  for (int i = 0; i < inverterCount; ++i) {
    const MeshNode n = meshCopy(i);
    snprintf(line, sizeof(line),
             "%02d id=%s addr=%04X hop=%04X route_s=%d heard_s=%d rssi=%d status_s=%d lists_ecu=%u cost=%u asked=%u answered=%u tries=%u noack=%u rreq=%u rrep=%u record_s=%d relays=",
             i + 1, Inv_Prop[i].invID, n.address, n.nextHop, age(n.routeAt), age(n.heardAt), n.rssi,
             age(n.statusAt), n.listsUs, n.costToUs, n.asked, n.answered, n.tries, n.noAck,
             n.discoveries, n.routeReplies, age(n.recordAt));
    out += line;
    for (uint8_t r = 0; r < n.relayCount; ++r) { snprintf(line, sizeof(line), r ? ",%04X" : "%04X", n.relays[r]); out += line; }
    out += " links=";
    for (uint8_t l = 0; l < n.linkCount; ++l) {
      snprintf(line, sizeof(line), l ? ",%04X:%u/%u" : "%04X:%u/%u", n.links[l].address, n.links[l].costs & 7, n.links[l].costs >> 4);
      out += line;
    }
    out += '\n';
  }
  return out;
}

// Single-frame replies (QS1) never reach deliverAsdu(), which saves the radio
// address of multi-fragment senders. Save it here, from validated telemetry
// only, and write to flash only when the address is new or has changed.
static void learnPollPeer(int which, uint16_t pan, uint16_t source) {
  if (which < 0 || which >= inverterCount || !pan || pan == 0xFFFF ||
      !pairValidAddress(source)) return;
  const uint32_t heard = ((uint32_t)pan << 16) | source;
  uint32_t peer = 0;
  if (radioPreference(Inv_Prop[which].invSerial, &peer, false) && peer == heard) return;
  peer = heard;
  const bool saved = radioPreference(Inv_Prop[which].invSerial, &peer, true);
  char line[112];
  snprintf(line, sizeof(line), "radio peer %s inverter=%d serial=%s pan=0x%04X src=0x%04X",
           saved ? "saved" : "SAVE FAILED", which, Inv_Prop[which].invSerial, pan, source);
  diagnosticsAppend(String(line));
}

// Poll broadcasts can produce replies from every inverter on the PAN. Keep
// all validated telemetry, independently of the strict control-command reader.
// Returns as soon as every inverter in until has replied, or after windowMs.
InverterMask readPollReplies(InverterMask wanted, InverterMask accepted, uint32_t since,
                             InverterMask until, uint32_t windowMs) {
  if (!apsRxQueue) return accepted;
  meshRadioPriority(true);
  const uint32_t started = millis();
  while ((accepted & until) != until) {
    const uint32_t elapsed = millis() - started;
    if (elapsed >= windowMs) break;
    ApsRxFrame f = {};
    if (xQueueReceive(apsRxQueue, &f, pdMS_TO_TICKS(windowMs - elapsed)) != pdTRUE) break;
    if ((int32_t)(f.receivedAt - since) < 0) { pollDiagnosticsCount(PD_STALE); continue; }
    if (f.pan != rawCurrentPan || f.cluster != 0x0106 ||
        f.sourceEp != 0x14 || f.destEp != 0x14) { pollDiagnosticsCount(PD_UNEXPECTED); continue; }
    uint8_t decoded[300];
    size_t length = 0;
    if (!apsDecryptIncoming(f.source, f.data, f.len, decoded, sizeof(decoded),
                            &length, nullptr)) { pollDiagnosticsCount(PD_DECRYPT_FAIL); continue; }
    // Match the clear serial, not a short address that can recur on another PAN.
    int which = -1;
    for (int i = 0; i < inverterCount; ++i) {
      uint8_t serial[6];
      if (apsSerialToBcd(Inv_Prop[i].invSerial, serial) &&
          length >= 6 && !memcmp(serial, decoded, 6)) { which = i; break; }
    }
    pollDiagnosticsReply(which);
    if (which < 0) { pollDiagnosticsCount(PD_UNEXPECTED); continue; }
    const PollTelemetryCheck check = pollTelemetryCheck(decoded, length, Inv_Prop[which].invType);
    if (check == POLL_VALID) {
      learnPollPeer(which, f.pan, f.source);
      if (f.pan == zbOperationalPan) meshAdoptId(which, f.source);
    }
    if (!(wanted & inverterBit(which))) { pollDiagnosticsCount(PD_UNEXPECTED); continue; }
    qt2CaptureObserve(which, decoded, length, f.source, f.cluster, f.rssi, f.lqi);
    if (accepted & inverterBit(which)) { pollDiagnosticsCount(PD_DUPLICATE); continue; }
    if (check != POLL_VALID) {
      const PollDiagCounter reason = check == POLL_BAD_LENGTH ? PD_BAD_LENGTH :
        check == POLL_BAD_KIND ? PD_BAD_KIND : check == POLL_BAD_CHECKSUM ? PD_BAD_CHECKSUM : PD_BAD_VALUE;
      pollDiagnosticsCount(reason);
      continue;
    }
    memcpy(f.data, decoded, length);
    f.len = length;
    char message[CC2530_MAX_SERIAL_BUFFER_SIZE] = {};
    formatApsReply(f, message);
    if (decodePollMessage(which, message) != 0) { pollDiagnosticsCount(PD_BAD_LENGTH); continue; }
    Inv_Data[which].radioRssi = f.rssi;
    Inv_Data[which].radioLqi = f.lqi;
    Inv_Data[which].radioMetricsValid = true;
    pollDiagnosticsAccepted(which);
    accepted |= inverterBit(which);
    pollPublishTelemetry(which);
  }
  meshRadioPriority(false);
  return accepted;
}

bool waitSerial2Available() {
  return apsRxQueue && uxQueueMessagesWaiting(apsRxQueue);
}

void empty_serial2() {
  if (apsRxQueue) {
    pollDiagnosticsCount(PD_QUEUE_CLEAR, uxQueueMessagesWaiting(apsRxQueue));
    xQueueReset(apsRxQueue);
  }
}

String checkSumString(char command[]) { (void)command; return String(); }
char *sLen(const char command[]) {
  static char result[3];
  snprintf(result, sizeof(result), "%02X", (unsigned)(strlen(command) / 2));
  return result;
}
int StrToHex(char str[]) { return (int)strtol(str, nullptr, 16); }
String ECU_REVERSE() {
  String id(ECU_ID);
  return id.substring(10,12)+id.substring(8,10)+id.substring(6,8)+
         id.substring(4,6)+id.substring(2,4)+id.substring(0,2);
}

char *split(char *str, const char *delim) {
  char *p = strstr(str, delim);
  if (!p) return nullptr;
  *p = 0;
  return p + strlen(delim);
}

void inverterReboot(int which) {
  char ecuRev[13], cmd[90];
  ECU_REVERSE().toCharArray(ecuRev, sizeof(ecuRev));
  snprintf(cmd, sizeof(cmd), "2401%s1414060001000F13%sFBFB06C1000000000000A6FEFE",
           Inv_Prop[which].invID, ecuRev);
  sendZB(cmd);
}

void resetValues(bool energy, bool mustSend) {
  for (int z = 0; z < inverterCount; z++) {
    for (int y = 0; y < 4; y++) Inv_Data[z].power[y] = 0.0;
    // pw_total is stored independently from the per-input values. Clear both
    // before publishing so SunSpec and every MQTT format report zero output
    // when Night Mode begins instead of retaining the final daytime sample.
    Inv_Data[z].pw_total = 0.0;
    if (energy) Inv_Data[z].en_total = 0;
    if (mustSend) mqttPoll(z);
  }
}
