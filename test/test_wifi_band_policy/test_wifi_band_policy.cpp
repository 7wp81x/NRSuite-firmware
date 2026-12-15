#include <unity.h>
#include "core/wifi_band_policy.h"

void setUp() {}
void tearDown() {}

void test_auto_uses_5g_when_supported() {
    const auto result = wifi_band::selectBand("auto", true);
    TEST_ASSERT_TRUE(result.ok);
    TEST_ASSERT_EQUAL(static_cast<int>(WifiBandMode::AUTO),
                      static_cast<int>(result.mode));
}

void test_auto_falls_back_to_2g() {
    const auto result = wifi_band::selectBand("auto", false);
    TEST_ASSERT_TRUE(result.ok);
    TEST_ASSERT_EQUAL(static_cast<int>(WifiBandMode::BAND_2G),
                      static_cast<int>(result.mode));
}

void test_accepts_legacy_24g_name() {
    const auto result = wifi_band::selectBand("2.4g", true);
    TEST_ASSERT_TRUE(result.ok);
    TEST_ASSERT_EQUAL(static_cast<int>(WifiBandMode::BAND_2G),
                      static_cast<int>(result.mode));
}

void test_rejects_5g_when_disabled() {
    const auto result = wifi_band::selectBand("5g", false);
    TEST_ASSERT_FALSE(result.ok);
    TEST_ASSERT_EQUAL_STRING("5 GHz is not enabled in this firmware build",
                             result.error);
}

void test_rejects_unknown_band() {
    const auto result = wifi_band::selectBand("6g", true);
    TEST_ASSERT_FALSE(result.ok);
    TEST_ASSERT_EQUAL_STRING("unsupported band", result.error);
}

int main(int argc, char** argv) {
    UNITY_BEGIN();
    RUN_TEST(test_auto_uses_5g_when_supported);
    RUN_TEST(test_auto_falls_back_to_2g);
    RUN_TEST(test_accepts_legacy_24g_name);
    RUN_TEST(test_rejects_5g_when_disabled);
    RUN_TEST(test_rejects_unknown_band);
    return UNITY_END();
}
