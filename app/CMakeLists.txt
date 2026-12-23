# Everything but main(), shared with the tests.
qt_add_library(app_core STATIC
  Activity.cpp Activity.h
  AppLink.cpp AppLink.h
  AppState.cpp AppState.h
  CodeEntry.cpp CodeEntry.h
  Backend.cpp Backend.h
  ConnectionList.cpp ConnectionList.h
  ConnectionPage.cpp ConnectionPage.h
  Describe.cpp Describe.h
  HealthPage.cpp HealthPage.h
  HistoryPage.cpp HistoryPage.h
  KeepUp.cpp KeepUp.h
  KeepUpEditor.cpp KeepUpEditor.h
  LogView.cpp LogView.h
  MainWindow.cpp MainWindow.h
  Notices.cpp Notices.h
  Notifier.h
  Platform.h
  Preferences.cpp Preferences.h
  ProfileForm.cpp ProfileForm.h
  SetupAssistant.cpp SetupAssistant.h
  QuickPanel.cpp QuickPanel.h
  Reopen.cpp Reopen.h
  SamlBrowser.cpp SamlBrowser.h
  SamlLogin.cpp SamlLogin.h
  ServiceInstaller.cpp ServiceInstaller.h
  ServiceText.cpp ServiceText.h
  SettingsStore.cpp SettingsStore.h
  SettingsPage.cpp SettingsPage.h
  StaleFailures.cpp StaleFailures.h
  StarPrompt.cpp StarPrompt.h
  UpdateCheck.cpp UpdateCheck.h
  TrayController.cpp TrayController.h
  Translations.cpp Translations.h
  TrayIcon.cpp TrayIcon.h
  TrustPrompt.cpp TrustPrompt.h
  VaultPrompt.cpp VaultPrompt.h
  ui/Icons.cpp ui/Icons.h
  ui/Theme.cpp ui/Theme.h
  ui/Widgets.cpp ui/Widgets.h
)
qt_add_resources(app_core saml
  PREFIX /saml
  BASE saml
  FILES saml/autofill.js)
if(APPLE)
  target_sources(app_core PRIVATE mac/Notifier.mm mac/Platform.mm mac/SamlBrowserMac.mm)
  set_source_files_properties(mac/Notifier.mm mac/Platform.mm mac/SamlBrowserMac.mm
    PROPERTIES COMPILE_OPTIONS -fobjc-arc)
  # besides AppKit and WebKit, what the Rust crates use: a static library
  # does not carry its own dependencies, and Corrosion only knows those of std
  target_link_libraries(app_core PRIVATE
    "-framework AppKit" "-framework WebKit" "-framework CoreFoundation" "-framework UserNotifications"
    "-framework Security" "-framework SystemConfiguration" "-framework Network" "-framework ServiceManagement")
else()
  target_sources(app_core PRIVATE
    linux/Notifier.cpp linux/Platform.cpp linux/StatusNotifier.cpp linux/StatusNotifier.h)
  # the desktop portal for its dark appearance, the tray, the notifications
  find_package(Qt6 REQUIRED COMPONENTS DBus)
  target_link_libraries(app_core PRIVATE Qt6::DBus)
  # the SAML login's browser; without it, no Cisco connection
  find_package(Qt6 COMPONENTS WebEngineWidgets QUIET)
  if(Qt6WebEngineWidgets_FOUND)
    target_sources(app_core PRIVATE linux/SamlBrowserWebEngine.cpp)
    target_link_libraries(app_core PUBLIC Qt6::WebEngineWidgets)
  else()
    target_sources(app_core PRIVATE linux/SamlBrowser.cpp)
  endif()
  message(STATUS "SAML login with Qt WebEngine: ${Qt6WebEngineWidgets_FOUND}")
  # the service's installer, from where the app is installed
  file(RELATIVE_PATH installer ${CMAKE_INSTALL_FULL_BINDIR}
    ${CMAKE_INSTALL_FULL_LIBEXECDIR}/tunneldeck/install-service)
  target_compile_definitions(app_core PRIVATE TUNNELDECK_INSTALLER="${installer}")
  # the quick panel by the tray icon on Wayland, where Plasma (and the
  # compositors of wlroots) let a layer say where it goes; without it, the
  # panel is a window that the desktop places
  find_package(LayerShellQt 6 CONFIG QUIET)
  if(LayerShellQt_FOUND)
    target_link_libraries(app_core PRIVATE LayerShellQt::Interface)
    target_compile_definitions(app_core PRIVATE TUNNELDECK_LAYER_SHELL)
  endif()
  message(STATUS "Quick panel as a Wayland layer (layer-shell-qt): ${LayerShellQt_FOUND}")
endif()
target_include_directories(app_core
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
  PRIVATE ${PROJECT_SOURCE_DIR}/crates/tunneldeck-client/include)
target_compile_definitions(app_core PUBLIC
  TUNNELDECK_VERSION="${PROJECT_VERSION}"
  QT_NO_CAST_FROM_ASCII QT_NO_CAST_TO_ASCII)
target_compile_options(app_core PRIVATE -Wall -Wextra)
target_link_libraries(app_core PUBLIC Qt6::Widgets PRIVATE Qt6::Svg tunneldeck_client)

qt_add_executable(TunnelDeck main.cpp)
target_link_libraries(TunnelDeck PRIVATE app_core)

# English in the code, Brazilian Portuguese by the system's language. The
# English file only has the plural forms. Kept in app_core, which the tests
# link too. Update the files with `cmake --build build --target update_translations`.
get_target_property(core_sources app_core SOURCES)
list(FILTER core_sources INCLUDE REGEX "^[^/].*\\.(cpp|h|mm)$")
qt_add_translations(app_core
  TS_FILES i18n/tunneldeck_pt_BR.ts i18n/tunneldeck_en.ts
  RESOURCE_PREFIX /i18n
  SOURCES ${core_sources} main.cpp
  LUPDATE_OPTIONS -no-obsolete -locations none)
# Qt's own words (OK, Cancel, Copy...): from the bundle on macOS, from the
# system on Linux
set(qt_translations "${QT6_INSTALL_PREFIX}/${QT6_INSTALL_TRANSLATIONS}")
if(APPLE AND EXISTS "${qt_translations}/qtbase_pt_BR.qm")
  qt_add_resources(app_core qtbase
    PREFIX /i18n
    BASE "${qt_translations}"
    FILES "${qt_translations}/qtbase_pt_BR.qm")
endif()

# The icon: one SVG, drawn at the iconset's sizes and packed by iconutil
qt_add_resources(app_core icon
  PREFIX /icon
  BASE ${PROJECT_SOURCE_DIR}/packaging/icon
  FILES ${PROJECT_SOURCE_DIR}/packaging/icon/tunneldeck.svg)
if(APPLE)
  qt_add_executable(icon_render ${PROJECT_SOURCE_DIR}/packaging/icon/render.cpp)
  set_target_properties(icon_render PROPERTIES MACOSX_BUNDLE FALSE)
  target_link_libraries(icon_render PRIVATE Qt6::Svg Qt6::Gui)
  set(iconset ${CMAKE_CURRENT_BINARY_DIR}/TunnelDeck.iconset)
  set(icns ${CMAKE_CURRENT_BINARY_DIR}/TunnelDeck.icns)
  add_custom_command(OUTPUT ${icns}
    COMMAND ${CMAKE_COMMAND} -E rm -rf ${iconset}
    COMMAND icon_render ${PROJECT_SOURCE_DIR}/packaging/icon/tunneldeck.svg ${iconset}
    COMMAND /usr/bin/iconutil -c icns -o ${icns} ${iconset}
    DEPENDS icon_render ${PROJECT_SOURCE_DIR}/packaging/icon/tunneldeck.svg
    VERBATIM)
  target_sources(TunnelDeck PRIVATE ${icns})
  set_source_files_properties(${icns} PROPERTIES MACOSX_PACKAGE_LOCATION Resources)
endif()

if(APPLE)
  set_target_properties(TunnelDeck PROPERTIES
    MACOSX_BUNDLE TRUE
    MACOSX_BUNDLE_ICON_FILE TunnelDeck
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
