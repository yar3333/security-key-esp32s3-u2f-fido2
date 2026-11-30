#pragma once

#include <stdint.h>

// The U2F command layer: what the device does with an APDU that arrives inside U2FHID_MSG.
// This is what gets installed as the transport's MSG handler; the transport owns the framing
// and the channel rules, this owns the instructions.
//
// Implemented: U2F_VERSION, U2F_REGISTER (4.2) and U2F_AUTHENTICATE (5.1-5.3) on P-256, with a
// persisted signature counter and the check-only P1 that U2F clients poll before prompting.
// Anything outside instructions 0x01-0x03 answers SW_INS_NOT_SUPPORTED, which is the correct reply
// for an instruction this device does not implement (the project journal) rather than pretending to
// half-support it.
//
// Both commands go through src/presence.h first. With no presence source installed the gate cannot
// be satisfied, so REGISTER and AUTHENTICATE answer SW_CONDITIONS_NOT_SATISFIED - the device is
// enumerable and U2F_VERSION works, but it will not sign. See src/main.cpp for what installs a
// source.
namespace u2f {
namespace commands {

// Signature matches transport::MsgHandler.
void handle_msg(uint32_t cid, const uint8_t* payload, uint16_t len);

}  // namespace commands
}  // namespace u2f
