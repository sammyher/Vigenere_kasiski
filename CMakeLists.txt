cmake_minimum_required(VERSION 3.14)
project(CryptoTool VERSION 1.0 DESCRIPTION "Vigenere Cipher and Kasiski Analysis Tool")

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_library(crypto_utils STATIC
    src/cipher/Vigenere.cpp
    src/cipher/Kasiski.cpp
    src/cipher/FTable.cpp
    src/io/FileHandler.cpp
)

target_include_directories(crypto_utils PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_executable(cryptotool src/cli/main.cpp)

target_link_libraries(cryptotool PRIVATE crypto_utils)
