#pragma once
#include <stdint.h>

// One place for the fleet size. Every per-inverter array, loop, file slot,
// bit mask and command range derives from this value.
//
// Raised from 9 to 22 for a 22 x QS1 installation. Limits that follow from it:
// - per-inverter bit masks are 32 bits wide, so the limit must stay <= 32;
// - power-limit requests use actionFlag = INVERTER_THROTTLE_FLAG_BASE + slot,
//   which must fit in the uint8_t actionFlag and stay clear of other codes
//   (the highest other code is 122);
// - "poll all" is requested with inverter number 99 on every command path.
// Host test harnesses may define a smaller fleet before including this file.
#ifndef YC600_MAX_NUMBER_OF_INVERTERS
#define YC600_MAX_NUMBER_OF_INVERTERS 22
#endif

#define INVERTER_THROTTLE_FLAG_BASE 200
#define INVERTER_POLL_ALL 99

static_assert(YC600_MAX_NUMBER_OF_INVERTERS <= 32,
              "InverterMask has one bit per inverter slot");
static_assert(INVERTER_THROTTLE_FLAG_BASE + YC600_MAX_NUMBER_OF_INVERTERS <= 255,
              "Throttle action flags must fit in uint8_t");
static_assert(YC600_MAX_NUMBER_OF_INVERTERS < INVERTER_POLL_ALL,
              "Poll-all code must not be a real inverter slot");

typedef uint32_t InverterMask;

inline InverterMask inverterBit(int slot) {
  return (slot >= 0 && slot < YC600_MAX_NUMBER_OF_INVERTERS)
      ? (InverterMask)1U << slot : 0;
}

// Reads a 1- or 2-digit inverter number from console text such as "12-AABB".
// Returns -1 when there is no number. *end (optional) points after the digits.
inline int parseInverterNumber(const char *text, const char **end = nullptr) {
  int value = -1, digits = 0;
  while (text && digits < 2 && text[digits] >= '0' && text[digits] <= '9') {
    value = (value < 0 ? 0 : value * 10) + (text[digits] - '0');
    ++digits;
  }
  if (text && text[digits] >= '0' && text[digits] <= '9') value = -1; // 3+ digits
  if (end) *end = text ? text + digits : text;
  return value;
}

inline bool inverterThrottleFlag(uint8_t flag) {
  return flag >= INVERTER_THROTTLE_FLAG_BASE &&
         flag < INVERTER_THROTTLE_FLAG_BASE + YC600_MAX_NUMBER_OF_INVERTERS;
}
