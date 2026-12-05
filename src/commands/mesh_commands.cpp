#include "commands/mesh_commands.h"

#include <cstring>

#include "app/AppContext.h"
#include "mesh.h"

bool handleMeshCommand(uint8_t id, JsonDocument& doc,
                       CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    if (std::strcmp(cmd, "MESH_ACTIVATE") == 0) {
        context.stopAllModules();
    }
    context.app.mesh.handleCommand(id, doc);
    return true;
}
