#pragma once

#include <Dispatcher.h>

namespace nodus {
namespace alpha {

// The radio owner calls this before Dispatcher can start another send.
// The dispatcher retains ownership of a transmission already in progress.
inline void discardQueuedForwards(mesh::PacketManager& packets) {
    for (int index = packets.getOutboundTotal() - 1; index >= 0; --index) {
        const auto* packet = packets.getOutboundByIdx(index);
        if (packet && packet->nodus_context.origin == Origin::Forwarded) {
            packets.free(packets.removeOutboundByIdx(index));
        }
    }
}

} // namespace alpha
} // namespace nodus
