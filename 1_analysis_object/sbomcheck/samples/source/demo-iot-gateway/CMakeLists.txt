cmake_minimum_required(VERSION 3.16)
project(demo_iot_gateway VERSION 0.1.0 LANGUAGES C)

# TLS for the uplink to the broker.
find_package(OpenSSL 3.0 REQUIRED)

# JSON encoding of sensor readings, fetched at configure time.
include(FetchContent)
FetchContent_Declare(
  cjson
  GIT_REPOSITORY https://github.com/DaveGamble/cJSON.git
  GIT_TAG        v1.7.18
)
FetchContent_MakeAvailable(cjson)

add_executable(gateway src/main.c)
target_link_libraries(gateway PRIVATE OpenSSL::SSL OpenSSL::Crypto cjson)
