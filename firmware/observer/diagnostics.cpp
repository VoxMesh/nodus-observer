#include "diagnostics.h"
#include "observer.h"
#if NODUS_ALPHA
#include <alpha/alpha.h>
#endif

#include <Arduino.h>
#include <esp_heap_caps.h>
#include <helpers/CommonCLI.h>
#include <helpers/radiolib/RadioLibWrappers.h>
#include <helpers/ui/DisplayDriver.h>

#include <inttypes.h>
#include <string.h>

namespace nodus {
namespace {

#if NODUS_ALPHA
const char* version() { return alpha::firmwareVersion(); }
constexpr char kMeshCore[] = "1.19.0";
constexpr char kBase[] = "a2921870ce519bc05db29e1a8aa6d717ba19624c";
#else
const char* version() { return "0.1.0-dev.1+mc.1.18.0"; }
constexpr char kMeshCore[] = "1.18.0";
constexpr char kBase[] = "81dbae592ffad40b4212bc0b37e82b38da08f4bc";
#endif
#if NODUS_RX_ONLY
constexpr char kProfile[] = "DEV / RX ONLY";
#else
constexpr char kProfile[] = "DEV / OBS+REPEATER";
#endif

bool paused = false;

const char* repeaterState(const NodePrefs& prefs) {
  return NODUS_RX_ONLY || prefs.disable_fwd ? "OFF" : "ON";
}

void printCounters(Print& out) {
  const auto& c = observer.counters();
  out.printf("observer=%s consumer=%s queued=%u high_water=%u capacity=%u\n",
             observer.enabled() ? "on" : "off", paused ? "paused" : "running",
             unsigned(observer.size()), unsigned(c.high_water), unsigned(kQueueCapacity));
  out.printf("attempts=%" PRIu64 " accepted=%" PRIu64 " dropped_full=%" PRIu64
             " dropped_invalid=%" PRIu64 " consumed=%" PRIu64 " seq=%" PRIu64 "\n",
             c.attempts, c.accepted, c.dropped_full, c.dropped_invalid, c.consumed, c.last_event_seq);
  out.printf("physical_rx=%" PRIu64 " parsed=%" PRIu64 " read_error=%" PRIu64
             " rx_start_fail=%" PRIu64 " rx_pool_empty=%" PRIu64 " parse_reject=%" PRIu64
             " rx_queue_full=%" PRIu64 "\n",
             c.physical_rx, c.observed(Kind::RxParsed), c.observed(Kind::RxDriverError),
             c.observed(Kind::RxStartFailed), c.observed(Kind::RxPoolEmpty),
             c.observed(Kind::RxParseRejected), c.observed(Kind::RxQueueFull));
  out.printf("tx_queued=%" PRIu64 " tx_forwarded=%" PRIu64 " tx_queue_full=%" PRIu64
             " tx_started=%" PRIu64 " tx_start_fail=%" PRIu64 " tx_complete=%" PRIu64
             " tx_timeout=%" PRIu64 " tx_blocked=%" PRIu64 "\n",
             c.observed(Kind::TxQueued), c.observed(Kind::TxQueued, Origin::Forwarded),
             c.observed(Kind::TxQueueFull), c.observed(Kind::TxStarted),
             c.observed(Kind::TxStartFailed), c.observed(Kind::TxComplete),
             c.observed(Kind::TxTimeout), c.observed(Kind::TxBlocked));
  if (const auto* last = observer.lastConsumed()) {
    out.printf("last_consumed=%" PRIu64 " kind=%u reception=%" PRIu64 "\n",
               last->event_seq, unsigned(last->kind), last->reception_id);
  }
}

}  // namespace

void printIdentity(Print& out, const NodePrefs& prefs) {
  out.printf("Nodus %s\nMeshCore %s %s\nProfile: %s\nRole: Observer\nRepeater: %s\nNode: %s\n",
             version(), kMeshCore, kBase, kProfile, repeaterState(prefs), prefs.node_name);
}

void renderIdentity(DisplayDriver& display, const NodePrefs& prefs, bool powering_off) {
  display.setTextSize(1);
  display.setColor(UIColor::primary_txt);
  display.setCursor(0, 0);
  display.print("Nodus / Observer");
  display.setCursor(0, 9);
  display.print(version());
  char line[22];
  snprintf(line, sizeof(line), "MeshCore %s %.6s", kMeshCore, kBase);
  display.setCursor(0, 18);
  display.print(line);
  display.setCursor(0, 27);
  display.print(kProfile);
  display.setCursor(0, 36);
  snprintf(line, sizeof(line), "Repeater: %s", repeaterState(prefs));
  display.print(line);
  display.setCursor(0, 45);
  snprintf(line, sizeof(line), "Node: %.15s", prefs.node_name);
  display.print(line);
  if (powering_off) {
    display.setCursor(0, 54);
    display.print("Turning OFF");
  }
}

bool handleLocalCommand(Print& out, const char* command, const NodePrefs& prefs,
                        const RadioLibWrapper& radio) {
  if (strcmp(command, "nodus info") == 0) {
    printIdentity(out, prefs);
  } else if (strcmp(command, "nodus stats") == 0) {
    printCounters(out);
  } else if (strcmp(command, "nodus radio") == 0) {
    out.printf("rx_mode=%s configured_mhz=%.3f bw_khz=%.2f sf=%u cr=4/%u rx_ok=%lu rx_errors=%lu\n",
               radio.isInRecvMode() ? "active" : "inactive", prefs.freq, prefs.bw,
               unsigned(radio.getSpreadingFactor()), unsigned(prefs.cr),
               static_cast<unsigned long>(radio.getPacketsRecv()),
               static_cast<unsigned long>(radio.getPacketsRecvErrors()));
  } else if (strcmp(command, "nodus memory") == 0) {
    out.printf("psram=%u psram_free=%u internal_free=%u internal_largest=%u dma_free=%u loop_stack_min=%u\n",
               unsigned(ESP.getPsramSize()), unsigned(ESP.getFreePsram()),
               unsigned(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
               unsigned(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
               unsigned(heap_caps_get_free_size(MALLOC_CAP_DMA)),
               unsigned(uxTaskGetStackHighWaterMark(nullptr)));
  } else if (strcmp(command, "nodus pause") == 0) {
    paused = true;
    out.println("consumer=paused");
  } else if (strcmp(command, "nodus resume") == 0) {
    paused = false;
    out.println("consumer=running");
  } else {
    return false;
  }
  return true;
}

void pollObserver() {
  if (!paused) observer.consume(4);
}

}  // namespace nodus
