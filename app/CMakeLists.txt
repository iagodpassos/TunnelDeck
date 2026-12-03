# Everything but main(), shared with the tests.
qt_add_library(app_core STATIC
  AppState.cpp AppState.h
  CodeDialog.cpp CodeDialog.h
  Backend.cpp Backend.h
  PanelWindow.cpp PanelWindow.h
  Platform.h
  SamlBrowser.cpp SamlBrowser.h
  SamlLogin.cpp SamlLogin.h
  ServiceInstaller.cpp ServiceInstaller.h
  TrayController.cpp TrayController.h
  TrayIcon.cpp TrayIcon.h
)
qt_add_resources(app_core saml
  PREFIX /saml
  BASE saml
  FILES saml/autofill.js)
if(APPLE)
  target_sources(app_core PRIVATE mac/Platform.mm mac/SamlBrowserMac.mm)
  set_source_files_properties(mac/Platform.mm mac/SamlBrowserMac.mm
    PROPERTIES COMPILE_OPTIONS -fobjc-arc)
  # besides AppKit and WebKit, what the Rust crates use: a static library
  # does not carry its own dependencies, and Corrosion only knows those of std
  target_link_libraries(app_core PRIVATE
    "-framework AppKit" "-framework WebKit" "-framework CoreFoundation"
    "-framework Security" "-framework SystemConfiguration")
else()
  target_sources(app_core PRIVATE linux/Platform.cpp linux/SamlBrowser.cpp)
endif()
target_include_directories(app_core
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
  PRIVATE ${PROJECT_SOURCE_DIR}/crates/tunneldeck-client/include)
target_compile_definitions(app_core PUBLIC
  TUNNELDECK_VERSION="${PROJECT_VERSION}"
  QT_NO_CAST_FROM_ASCII QT_NO_CAST_TO_ASCII)
target_compile_options(app_core PRIVATE -Wall -Wextra)
target_link_libraries(app_core PUBLIC Qt6::Widgets PRIVATE tunneldeck_client)

qt_add_executable(TunnelDeck main.cpp)
target_link_libraries(TunnelDeck PRIVATE app_core)

if(APPLE)
  set_target_properties(TunnelDeck PROPERTIES
    MACOSX_BUNDLE TRUE
    MACOSX_BUNDLE_INFO_PLIST ${PROJECT_SOURCE_DIR}/packaging/macos/Info.plist.in
    MACOSX_BUNDLE_BUNDLE_NAME TunnelDeck
    MACOSX_BUNDLE_GUI_IDENTIFIER io.github.iagodpassos.tunneldeck
    MACOSX_BUNDLE_BUNDLE_VERSION ${PROJECT_VERSION}
    MACOSX_BUNDLE_SHORT_VERSION_STRING ${PROJECT_VERSION})
  # The service and the command line tool travel inside the bundle; neither
  # of them loads anything from it. Checked on every build, not after the
  # app's own: a change to the service alone must reach the bundle too.
  set(copies "")
  foreach(tool tunneldeckd tunneldeckctl)
    list(APPEND copies COMMAND ${CMAKE_COMMAND} -E copy_if_different
      $<TARGET_FILE:${tool}> $<TARGET_BUNDLE_CONTENT_DIR:TunnelDeck>/MacOS/${tool})
  endforeach()
  add_custom_target(bundle-tools ALL ${copies} VERBATIM)
  add_dependencies(bundle-tools TunnelDeck tunneldeckd tunneldeckctl)
endif()

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
