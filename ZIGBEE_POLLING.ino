#include "QS1_MESH.h"

// A fleet round accepts each inverter once, even when its reply arrives during
// another inverter's broadcast. Manual single-inverter polls stay isolated.
static InverterMask pollRoundAccepted = 0; // one bit per inverter slot
static uint32_t pollRoundReceiveSince = 0;
static uint8_t pollRoundPass = 1; // which time round the inverters are being asked
constexpr uint8_t POLL_MAX_PASSES = 5;

// Results of the latest rounds and of each way of asking, for /diagnostics/mesh.
struct PollRoundResult { uint32_t startedMs, lastedMs; InverterMask accepted, paired; uint8_t passes, mode; };
static PollRoundResult pollRoundHistory[16] = {};
static uint32_t pollRoundCount = 0;
enum PollWay : uint8_t { POLL_OPENING, POLL_DIRECT, POLL_CLOSING, POLL_WAYS };
static uint32_t pollWayAsked[POLL_WAYS] = {}, pollWayReplies[POLL_WAYS] = {};

static uint8_t pollMaskCount(InverterMask mask) {
  uint8_t n = 0;
  for (int i = 0; i < inverterCount; ++i) n += (mask & inverterBit(i)) != 0;
  return n;
}

void pollingRoundBegin() {
  pollRoundAccepted = 0;
  pollRoundPass = 1;
  empty_serial2();
  pollRoundReceiveSince = millis();
}

void pollPublishTelemetry(int which) {
  polled[which] = true;
  if (timeRetrieved) inverterLastPollSuccess[which] = ecuNow();
  energyRecordTelemetry(which);
  sampleReceived(which);
  yield();
  mqttPoll(which);
  yield();
}

bool pollingRoundSucceeded() {
  bool any = false;
  bool all = true;
  InverterMask paired = 0;
  for (int i = 0; i < inverterCount; ++i) {
    if (!strcmp(Inv_Prop[i].invID, "0000")) continue;
    any = true;
    paired |= inverterBit(i);
    polled[i] = (pollRoundAccepted & inverterBit(i)) != 0;
    all = all && polled[i];
  }
  pollRoundHistory[pollRoundCount++ % 16] = {pollRoundReceiveSince, (uint32_t)millis() - pollRoundReceiveSince,
                                             (InverterMask)(pollRoundAccepted & paired), paired, pollRoundPass, meshMode};
  return any && all;
}

String pollingRoundReport() {
  static const char *const ways[] = {"opening_call", "direct", "closing_call"};
  String out;
  char line[120];
  for (uint8_t w = 0; w < POLL_WAYS; ++w) {
    snprintf(line, sizeof(line), "%s sent=%lu replies=%lu%s", ways[w], (unsigned long)pollWayAsked[w],
             (unsigned long)pollWayReplies[w], w + 1 < POLL_WAYS ? "; " : "\n");
    out += line;
  }
  const uint32_t count = pollRoundCount;
  for (uint32_t k = count > 16 ? count - 16 : 0; k < count; ++k) {
    const PollRoundResult r = pollRoundHistory[k % 16];
    snprintf(line, sizeof(line), "round %lu at=%lus lasted=%lus passes=%u mode=%u reported=%u/%u missing=", (unsigned long)(k + 1),
             (unsigned long)(r.startedMs / 1000), (unsigned long)(r.lastedMs / 1000), r.passes, r.mode,
             pollMaskCount(r.accepted), pollMaskCount(r.paired));
    out += line;
    for (int i = 0; i < inverterCount; ++i)
      if ((r.paired & ~r.accepted) & inverterBit(i)) { snprintf(line, sizeof(line), "%02d ", i + 1); out += line; }
    out += '\n';
  }
  return out;
}

// A round asks everyone once, then goes back to those that did not answer. That
// spreads the attempts out in time, so one burst of interference costs less.
bool pollingRoundHas(int which) { return pollRoundAccepted & inverterBit(which); }

// True when another pass is worth making; the scheduler then starts over.
bool pollingNextPass() {
  if (!(meshMode & MESH_UNICAST) || pollRoundPass >= POLL_MAX_PASSES) return false;
  uint8_t missing = 0;
  for (int i = 0; i < inverterCount; ++i)
    missing += strcmp(Inv_Prop[i].invID, "0000") && !pollingRoundHas(i);
  // Another pass must still leave the round shorter than the poll interval.
  if (!missing || millis() - pollRoundReceiveSince + 3000UL + missing * 1150UL > 52000UL) return false;
  ++pollRoundPass;
  return true;
}

// One addressed request per pass, each over a different path; a manual poll
// makes all three at once. Late answers from others still count for the round.
static void pollingAskOne(int which, bool fleet) {
  InverterMask wanted = inverterBit(which);
  if (fleet)
    for (int i = 0; i < inverterCount; ++i)
      if (strlen(Inv_Prop[i].invSerial) == 12) wanted |= inverterBit(i);
  InverterMask accepted = fleet ? pollRoundAccepted : 0;
  if (!fleet) empty_serial2();
  const uint32_t since = fleet ? pollRoundReceiveSince : millis();
  const uint8_t first = fleet ? pollRoundPass : 1, last = fleet ? pollRoundPass : 3;
  const uint8_t before = pollMaskCount(accepted);
  for (uint8_t attempt = first; attempt <= last; ++attempt) {
    if (attempt > first) delay(60 + (esp_random() % 90));
    pollDiagnosticsStart(which, attempt, wanted);
    const bool txOk = meshSendRead(which, 0xBB, (attempt - 1) % 3 + 1);
    ++pollWayAsked[POLL_DIRECT];
    // The inverter may have the request even when its confirmation got lost.
    accepted = readPollReplies(wanted, accepted, since, inverterBit(which), txOk ? ((meshMode & MESH_LISTEN_FIRST) ? 450 : 700) : 250);
    const bool answered = accepted & inverterBit(which);
    pollDiagnosticsFinish(txOk, answered ? 0 : 50, accepted);
    if (answered) break;
  }
  if (fleet) pollRoundAccepted = accepted;
  errorCode = (accepted & inverterBit(which)) ? 0 : 50;
  pollWayReplies[POLL_DIRECT] += pollMaskCount(accepted) - before;
  meshPollResult(which, !errorCode);
  if (errorCode) consoleOut("inverter " + String(which) + " did not answer");
}

// One call to everyone still missing: before a pass, and to close the round.
void pollingAskRest(bool closing) {
  if (!(meshMode & MESH_UNICAST) || !(meshMode & MESH_REST) || zigbeeUp != 1) return;
  InverterMask missing = 0;
  int first = -1;
  for (int i = 0; i < inverterCount; ++i) {
    if (!strcmp(Inv_Prop[i].invID, "0000") || (pollRoundAccepted & inverterBit(i))) continue;
    if (first < 0) first = i;
    missing |= inverterBit(i);
  }
  if (first < 0) return;
  char ecuIdReverse[13], pollCommand[65] = {};
  ECU_REVERSE().toCharArray(ecuIdReverse, sizeof(ecuIdReverse));
  snprintf(pollCommand, sizeof(pollCommand), "2401%s1414060001000F13%sFBFB06BB000000000000C1FEFE",
           Inv_Prop[first].invID, ecuIdReverse);
  const PollWay way = closing ? POLL_CLOSING : POLL_OPENING;
  for (uint8_t call = 0; call < (closing ? 2 : 1) && (pollRoundAccepted & missing) != missing; ++call) {
    if (call) delay(400);  // a gap for Wi-Fi
    const uint8_t before = pollMaskCount(pollRoundAccepted);
    pollDiagnosticsStart(first, closing ? 9 : 8, missing);
    const bool txOk = sendZB(pollCommand);
    if (txOk) pollRoundAccepted = readPollReplies(missing, pollRoundAccepted, pollRoundReceiveSince, missing, closing ? 3200 : 2000);
    ++pollWayAsked[way];
    pollWayReplies[way] += pollMaskCount(pollRoundAccepted) - before;
    pollDiagnosticsFinish(txOk, (pollRoundAccepted & missing) ? 0 : 50, pollRoundAccepted);
  }
}

void pollingCollect(int which, bool fleet) {
  if (which < 0 || which >= inverterCount) return;
  if (fleet && (pollRoundAccepted & inverterBit(which))) return;
  // In a round the last result stands until the round is over; it still expires
  // by age. Clearing it here showed every inverter offline while it was asked.
  if (!fleet) polled[which] = false;
  if (zigbeeUp != 1) {
    consoleOut(F("skipping poll, native 802.15.4 transport down"));
    return;
  }
  if (meshCanAsk(which)) { pollingAskOne(which, fleet); return; }
  InverterMask wanted = inverterBit(which);
  if (fleet) {
    // An inverter without a saved radio address is polled on the ECU's own PAN,
    // so it belongs to that group: it may answer during any turn, and the others
    // may answer during its turn.
    uint16_t pan = zbOperationalPan;
    apsRadioLoadPeer(Inv_Prop[which].invSerial, &pan, nullptr);
    for (int i = 0; i < inverterCount; ++i) {
      if (!strcmp(Inv_Prop[i].invID, "0000")) continue;
      uint16_t peerPan = zbOperationalPan;
      apsRadioLoadPeer(Inv_Prop[i].invSerial, &peerPan, nullptr);
      if (peerPan == pan) wanted |= inverterBit(i);
    }
  }
  InverterMask accepted = fleet ? pollRoundAccepted : 0;
  if (!fleet) empty_serial2();
  const uint32_t since = fleet ? pollRoundReceiveSince : millis();
  char pollCommand[65] = {};
  char ecuIdReverse[13];
  ECU_REVERSE().toCharArray(ecuIdReverse, sizeof(ecuIdReverse));
  snprintf(pollCommand, sizeof(pollCommand),
           "2401%s1414060001000F13%sFBFB06BB000000000000C1FEFE",
           Inv_Prop[which].invID, ecuIdReverse);
  for (uint8_t attempt = 0; attempt < 2; ++attempt) {
    if (attempt) {
      uint16_t backoffMs = 300 + (esp_random() % 301);
      diagnosticsAppend("poll retry inverter=" + String(which) +
                        " after=" + String(backoffMs) + "ms");
      delay(backoffMs);
    }
    pollDiagnosticsStart(which, attempt + 1, wanted);
    apsPollDirectRetry = attempt == 1;  // Experiment: QS1 retries go direct.
    const bool txOk = sendZB(pollCommand);
    apsPollDirectRetry = false;
    if (txOk) accepted = readPollReplies(wanted, accepted, since, wanted, 3200);
    if (!(accepted & inverterBit(which)))
      qt2CaptureObserve(which, nullptr, 0, 0, 0x0106, 0, 0);
    pollDiagnosticsFinish(txOk, (accepted & inverterBit(which)) ? 0 : 50, accepted);
    if (accepted & inverterBit(which)) break;
  }
  if (fleet) pollRoundAccepted = accepted;
  errorCode = (accepted & inverterBit(which)) ? 0 : 50;
  if (errorCode) consoleOut("polling failed with errorcode " + String(errorCode));
}

void polling(int which) { pollingCollect(which, false); }
void pollingForRound(int which) { pollingCollect(which, true); }
