#pragma once
#include <cstring>
#include "INVERTER_LIMIT.h"

// Return destinations must be pages, never API calls, actions or /back itself.
// Older firmware may have persisted an obsolete or incomplete URL in NVS.
inline const char *webReturnDestination(const char *candidate, int count) {
  static const char *const pages[] = {
    "/", "/menu", "/basicconfig", "/mqtt", "/time", "/journal", "/inverters",
    "/system", "/network", "/antenna", "/energy", "/settings", "/grid-profile",
    "/console", "/diagnostics", "/fleet-name", "/home-assistant"
  };
  if (!candidate) return "/";
  for (const char *page : pages) if (!strcmp(candidate, page)) return candidate;
  const char *prefixes[] = {"/inverter-details?inv=", "/inverter/select?welke="};
  for (const char *prefix : prefixes) {
    const size_t length = strlen(prefix);
    if (strncmp(candidate, prefix, length)) continue;
    const char *index = candidate + length;
    const char *end = nullptr;
    const int slot = parseInverterNumber(index, &end);
    // "0".. "21" without leading zeros; 99 is the add-inverter page.
    const bool canonical = slot >= 0 && *end == '\0' && (index[0] != '0' || index[1] == '\0');
    if (canonical && slot < count && slot < YC600_MAX_NUMBER_OF_INVERTERS)
      return candidate;
    if (!strcmp(prefix, "/inverter/select?welke=") && !strcmp(index, "99") &&
        count < YC600_MAX_NUMBER_OF_INVERTERS)
      return candidate;
  }
  return "/";
}
