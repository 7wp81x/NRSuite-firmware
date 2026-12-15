#include <unity.h>

#include "core/wifi_channels.h"

void setUp(void) {}
void tearDown(void) {}

void test_channel_validation() {
    TEST_ASSERT_TRUE(wifi_channels::isValidChannel(1));
    TEST_ASSERT_TRUE(wifi_channels::isValidChannel(14));
    TEST_ASSERT_TRUE(wifi_channels::isValidChannel(36));
    TEST_ASSERT_TRUE(wifi_channels::isValidChannel(177));
    TEST_ASSERT_FALSE(wifi_channels::isValidChannel(0));
    TEST_ASSERT_FALSE(wifi_channels::isValidChannel(15));
    TEST_ASSERT_FALSE(wifi_channels::isValidChannel(35));
    TEST_ASSERT_FALSE(wifi_channels::isValidChannel(178));
}

void test_band_mapping() {
    TEST_ASSERT_EQUAL_STRING("2g", wifi_channels::bandForChannel(6));
    TEST_ASSERT_EQUAL_STRING("5g", wifi_channels::bandForChannel(36));
    TEST_ASSERT_EQUAL_STRING("2g", wifi_channels::bandModeName(WifiBandMode::BAND_2G));
    TEST_ASSERT_EQUAL_STRING("5g", wifi_channels::bandModeName(WifiBandMode::BAND_5G));
    TEST_ASSERT_EQUAL_STRING("auto", wifi_channels::bandModeName(WifiBandMode::AUTO));
}

void test_5ghz_channel_bits() {
    TEST_ASSERT_EQUAL_INT(1, wifi_channels::channel5gBit(36));
    TEST_ASSERT_EQUAL_INT(28, wifi_channels::channel5gBit(177));
    TEST_ASSERT_EQUAL_INT(-1, wifi_channels::channel5gBit(6));
    TEST_ASSERT_EQUAL_INT(-1, wifi_channels::channel5gBit(200));
}

int main(int argc, char** argv) {
    UNITY_BEGIN();
    RUN_TEST(test_channel_validation);
    RUN_TEST(test_band_mapping);
    RUN_TEST(test_5ghz_channel_bits);
    return UNITY_END();
}
