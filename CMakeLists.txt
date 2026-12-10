cmake_minimum_required(VERSION 3.22)

# The macOS the app needs is the one Qt needs. It also reaches cargo, so
# the Rust code is built for the same version.
set(CMAKE_OSX_DEPLOYMENT_TARGET "14.4" CACHE STRING "Oldest macOS supported")

project(TunnelDeck VERSION 0.1.0 LANGUAGES C CXX)
if(APPLE)
  enable_language(OBJCXX)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Qt6 6.4 REQUIRED COMPONENTS Widgets Svg LinguistTools)
qt_standard_project_setup()

# the system's, for packages built without the network; else fetched
find_package(Corrosion 0.5 QUIET)
if(NOT Corrosion_FOUND)
  include(FetchContent)
  FetchContent_Declare(Corrosion
    GIT_REPOSITORY https://github.com/corrosion-rs/corrosion.git
    GIT_TAG 1499b14e4906a2890f5cee1547c8848db261753d) # v0.6.1
  FetchContent_MakeAvailable(Corrosion)
endif()

corrosion_import_crate(
  MANIFEST_PATH Cargo.toml
  CRATES tunneldeck-client tunneldeckd tunneldeckctl
  LOCKED)

include(CTest)
include(GNUInstallDirs)
add_subdirectory(app)
if(UNIX AND NOT APPLE)
  add_subdirectory(packaging/linux)
endif()
