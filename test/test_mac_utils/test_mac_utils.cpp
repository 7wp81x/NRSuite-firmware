#include <unity.h>
#include "core/mac_utils.h"

void setUp() {}
void tearDown() {}

void test_parse_valid_mac() {
    uint8_t mac[6] = {};
    TEST_ASSERT_TRUE(mac_utils::parse("AA:BB:CC:01:02:03", mac));
    TEST_ASSERT_EQUAL_UINT8(0xAA, mac[0]);
    TEST_ASSERT_EQUAL_UINT8(0x03, mac[5]);
}

void test_parse_rejects_null_or_empty() {
    uint8_t mac[6] = {};
    TEST_ASSERT_FALSE(mac_utils::parse(nullptr, mac));
    TEST_ASSERT_FALSE(mac_utils::parse("", mac));
}

void test_parse_rejects_malformed() {
    uint8_t mac[6] = {};
    TEST_ASSERT_FALSE(mac_utils::parse("AA:BB:CC:01:02", mac));
    TEST_ASSERT_FALSE(mac_utils::parse("not-a-mac", mac));
}

void test_format_uppercase_roundtrip() {
    const uint8_t mac[6] = {0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03};
    char text[18] = {};
    mac_utils::format(mac, text);
    TEST_ASSERT_EQUAL_STRING("AA:BB:CC:01:02:03", text);
}

int main(int argc, char** argv) {
    UNITY_BEGIN();
    RUN_TEST(test_parse_valid_mac);
    RUN_TEST(test_parse_rejects_null_or_empty);
    RUN_TEST(test_parse_rejects_malformed);
    RUN_TEST(test_format_uppercase_roundtrip);
    return UNITY_END();
}
