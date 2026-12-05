#include <unity.h>
#include "app/MemoryLogPolicy.h"

void setUp() {}
void tearDown() {}

void test_memory_log_policy_keeps_known_heavy_commands() {
    TEST_ASSERT_TRUE(app_policy::shouldLogMemoryCommand("SCAN_WIFI"));
    TEST_ASSERT_TRUE(app_policy::shouldLogMemoryCommand("DEAUTH"));
    TEST_ASSERT_TRUE(app_policy::shouldLogMemoryCommand("DEAUTH_BURST"));
    TEST_ASSERT_TRUE(app_policy::shouldLogMemoryCommand("WPS_PIXIE_ATTEMPT"));
}

void test_memory_log_policy_keeps_start_stop_prefixes() {
    TEST_ASSERT_TRUE(app_policy::shouldLogMemoryCommand("START_PORTAL"));
    TEST_ASSERT_TRUE(app_policy::shouldLogMemoryCommand("STOP_BEACON"));
    TEST_ASSERT_FALSE(app_policy::shouldLogMemoryCommand("STATUS"));
    TEST_ASSERT_FALSE(app_policy::shouldLogMemoryCommand(nullptr));
    TEST_ASSERT_FALSE(app_policy::shouldLogMemoryCommand(""));
}

int main(int argc, char** argv) {
    UNITY_BEGIN();
    RUN_TEST(test_memory_log_policy_keeps_known_heavy_commands);
    RUN_TEST(test_memory_log_policy_keeps_start_stop_prefixes);
    return UNITY_END();
}
