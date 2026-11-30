// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
// ESP32-S3 implementation of the transport's one platform seam
// (include/u2f_backend.h): 64-byte HID reports in and out, plus the WINK indicator.
//
// Written against the core's own headers and sources, which are the citations in the
// comments below: cores/esp32/USB.cpp (USB::begin -> tinyusb_init),
// cores/esp32/esp32-hal-tinyusb.c (tinyusb_driver_install + the "usbd" task that runs
// tud_task), cores/esp32/main.cpp (the core starts the USB device itself only when
// ARDUINO_USB_ON_BOOT is set, so a plain app has to call USB.begin()), and
// libraries/USB/src/USBHID.h plus USBHID.cpp (USBHIDDevice, addDevice, SendReport).
// Nothing here was copied from an existing ESP32 FIDO project - see NOTICE section 3 for
// why that distinction is written down rather than assumed.
//
// Built only for the TinyUSB-OTG selection: with ARDUINO_USB_MODE=1 the hardware
// CDC/USB-Serial-JTAG block owns the D+/D- pins and cannot present a HID interface, which
// is also why the FIDO env in platformio.ini sets ARDUINO_USB_MODE=0. The file is excluded
// from the baseline env by build_src_filter; the guard below is the second line of defence
// and keeps a mis-set filter a link error rather than a silently non-working key.

#include "u2f_backend_esp32.h"

#include "u2f_backend.h"
#include "u2f_hid_protocol.h"

#if !ARDUINO_USB_MODE

#include <Arduino.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

#include <USB.h>
#include <USBHID.h>

namespace {

// 64-byte reports with no report id: U2FHID puts its own header (cid, cmd, bcnt / seq) at
// the start of every report, and the FIDO usage page (0xF1D0) descriptor from TinyUSB
// describes exactly that - one fixed-size input and one fixed-size output report.
const uint8_t kFidoReportDescriptor[] = {TUD_HID_REPORT_DESC_FIDO_U2F(u2fhid::kReportSize)};

// OUT reports are queued rather than handled where they arrive, because they arrive on the
// TinyUSB task ("usbd", created by tinyusb_driver_install in esp32-hal-tinyusb.c:946, which
// runs tud_task in a loop) while the transport runs on the Arduino loop task. Answering a
// U2F command from the USB task would mean sending the reply from inside tud_task's own
// callback, and it would put protocol state on whatever core the scheduler happened to put
// that task on. A queue also means the transport keeps its one-report-per-call pacing (see
// service_incoming in u2f_transport.cpp) without dropping the reports that arrive while it
// is doing something else.
//
// Eight slots holds a whole maximum-size U2F request: the longest request the transport
// accepts is 396 bytes = 1 init + 6 continuation reports, with room to spare while loop()
// is busy. Overflow drops the newest report, which the transport then reports as a
// sequence error (ERR_INVALID_SEQ) - the host's own retry path - rather than corrupting a
// message.
constexpr UBaseType_t kRxQueueDepth = 8;

struct RxReport {
  uint8_t data[u2fhid::kReportSize];
  uint16_t len;
};

QueueHandle_t rx_queue = nullptr;

// How long SendReport() may wait for the host to take a report. USBHID::SendReport blocks
// until tud_hid_report_complete_cb gives its semaphore, i.e. until the host polls the IN
// endpoint, which a live U2F host does about every millisecond. A host that stopped polling
// leaves the first report unfinished for this long and makes every later one fail fast
// because the endpoint FIFO is still occupied, so the cost of a dead host is one wait, not
// one per frame of a long response.
constexpr uint32_t kSendTimeoutMs = 100;

class FidoHidDevice final : public USBHIDDevice {
 public:
  uint16_t _onGetDescriptor(uint8_t* buffer) override {
    memcpy(buffer, kFidoReportDescriptor, sizeof(kFidoReportDescriptor));
    return sizeof(kFidoReportDescriptor);
  }

  void _onOutput(uint8_t report_id, const uint8_t* buffer, uint16_t len) override {
    // Runs on the usbd task. Keep it short: copy and move on.
    if (report_id != 0) {
      // The FIDO descriptor declares no report ids, so a nonzero id means the host is
      // talking some other protocol at us. Dropping it leaves the endpoint to be re-armed
      // by the next report.
      return;
    }
    RxReport item;
    item.len = len > u2fhid::kReportSize ? u2fhid::kReportSize : len;
    memcpy(item.data, buffer, item.len);
    if (rx_queue != nullptr) {
      xQueueSend(rx_queue, &item, 0);  // no waiting: the usbd task must not block on us
    }
  }
};

USBHID fido_hid;
FidoHidDevice fido_device;

}  // namespace

namespace u2f {
namespace backend {

int readFrame(uint8_t* report) {
  if (rx_queue == nullptr) return 0;
  RxReport item;
  if (xQueueReceive(rx_queue, &item, 0) != pdTRUE) return 0;
  memcpy(report, item.data, item.len);
  return item.len;
}

bool writeFrame(const uint8_t* report) {
  // Report id 0: the descriptor has no ids, so the whole 64 bytes are the report.
  return fido_hid.SendReport(0, report, u2fhid::kReportSize, kSendTimeoutMs);
}

void winkLed(bool on) {
  // Deliberately nothing. The one led on a DevKitC-1 is the WS2812 on GPIO48, which needs
  // an RMT-driven NeoPixel signal rather than a GPIO write, and there is no board here to
  // check either the pin or the timing on. So WINK is not advertised at all
  // (kSupportsWink in include/u2f_transport.h is false) rather than promised and not
  // shown. Implementing this is the only thing standing between that constant and true.
  (void)on;
}

}  // namespace backend
}  // namespace u2f

bool u2fBackendBegin() {
  if (rx_queue == nullptr) {
    rx_queue = xQueueCreate(kRxQueueDepth, sizeof(RxReport));
    if (rx_queue == nullptr) return false;
  }

  // Three calls, in this order, each for a reason read out of the core rather than guessed:
  // addDevice() first, because the report descriptor is read from _onGetDescriptor() while
  // the configuration descriptor is being assembled inside USB.begin()
  // (esp32-hal-tinyusb.c:913 -> :750 -> USBHID.cpp:194), so a device registered after that
  // would never be described to the host; USBHID::begin() next, because it is only what
  // creates the TX semaphore and mutex that SendReport() refuses to work without
  // (USBHID.cpp:289-296); USB.begin() last, and called by us, because cores/esp32/main.cpp
  // starts the device only for the core's own ARDUINO_USB_ON_BOOT interfaces (CDC/MSC/DFU)
  // - with all three off, nothing else would ever start the stack.
  if (!fido_hid.addDevice(&fido_device, sizeof(kFidoReportDescriptor))) {
    return false;
  }
  fido_hid.begin();
  return USB.begin();
}

#endif  // !ARDUINO_USB_MODE
