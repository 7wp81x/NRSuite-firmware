#include "commands/status_commands.h"

#include "app/AppContext.h"
#include "app/StatusService.h"

bool handleStatusCommand(uint8_t id, JsonDocument& doc,
                         CommandContext& context) {
    (void)doc;
    status_service::sendStatusResponse(context.app, context.proto, id);
    return true;
}
