/*
 * SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "doctest.h"

struct SketchSerial {
  const char* message = nullptr;
  void begin(unsigned long)
  {}
  void println(const char* text)
  {
    message = text;
  }
};

static SketchSerial Serial;
#include "AESCTR/AESCTR.ino"

TEST_CASE("AES-CTR sketch initializes the runtime S-box before its known-answer test")
{
  setup();
  REQUIRE(Serial.message != nullptr);
  CHECK(strcmp(Serial.message, "AES-CTR self-test passed") == 0);
}
