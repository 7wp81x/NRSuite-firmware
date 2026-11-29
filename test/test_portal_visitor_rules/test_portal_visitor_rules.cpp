#include <unity.h>

#include "../../src/portal_visitor_rules.h"

void setUp() {}
void tearDown() {}

void test_idle_timeout_normalization() {
    TEST_ASSERT_EQUAL_UINT16(0, portal_visitor::normalizeIdleKickSeconds(0));
    TEST_ASSERT_EQUAL_UINT16(30, portal_visitor::normalizeIdleKickSeconds(1));
    TEST_ASSERT_EQUAL_UINT16(60, portal_visitor::normalizeIdleKickSeconds(60));
    TEST_ASSERT_EQUAL_UINT16(120, portal_visitor::normalizeIdleKickSeconds(120));
    TEST_ASSERT_EQUAL_UINT16(600, portal_visitor::normalizeIdleKickSeconds(9999));
}

void test_idle_timeout_elapsed() {
    TEST_ASSERT_FALSE(portal_visitor::idleTimeoutElapsed(1000, 1000, 0));
    TEST_ASSERT_FALSE(portal_visitor::idleTimeoutElapsed(119999, 0, 120));
    TEST_ASSERT_TRUE(portal_visitor::idleTimeoutElapsed(120000, 0, 120));
    TEST_ASSERT_TRUE(portal_visitor::idleTimeoutElapsed(121000, 1000, 120));
}

void test_idle_timeout_handles_millis_rollover() {
    const uint32_t now = 0x00020000U;
    const uint32_t last = 0xFFFFF000U;
    TEST_ASSERT_TRUE(portal_visitor::idleTimeoutElapsed(now, last, 60));
}

void test_mac_parse_and_format() {
    uint8_t mac[6] = {};
    TEST_ASSERT_TRUE(portal_visitor::parseMac("aa:bb:cc:dd:ee:ff", mac));
    TEST_ASSERT_EQUAL_UINT8(0xAA, mac[0]);
    TEST_ASSERT_EQUAL_UINT8(0xFF, mac[5]);

    char text[18] = {};
    portal_visitor::formatMac(mac, text);
    TEST_ASSERT_EQUAL_STRING("AA:BB:CC:DD:EE:FF", text);
}

void test_mac_parse_rejects_bad_input() {
    uint8_t mac[6] = {};
    TEST_ASSERT_FALSE(portal_visitor::parseMac("", mac));
    TEST_ASSERT_FALSE(portal_visitor::parseMac("AA:BB:CC:DD:EE", mac));
    TEST_ASSERT_FALSE(portal_visitor::parseMac("GG:BB:CC:DD:EE:FF", mac));
    TEST_ASSERT_FALSE(portal_visitor::parseMac("AA-BB-CC-DD-EE-FF", mac));
}

void test_unicast_mac_validation() {
    uint8_t unicast[6] = {0x02, 0, 0, 0, 0, 1};
    uint8_t multicast[6] = {0x01, 0, 0, 0, 0, 1};
    TEST_ASSERT_TRUE(portal_visitor::isUnicastMac(unicast));
    TEST_ASSERT_FALSE(portal_visitor::isUnicastMac(multicast));
}

int main(int, char**) {
    UNITY_BEGIN();
    RUN_TEST(test_idle_timeout_normalization);
    RUN_TEST(test_idle_timeout_elapsed);
    RUN_TEST(test_idle_timeout_handles_millis_rollover);
    RUN_TEST(test_mac_parse_and_format);
    RUN_TEST(test_mac_parse_rejects_bad_input);
    RUN_TEST(test_unicast_mac_validation);
    return UNITY_END();
}
