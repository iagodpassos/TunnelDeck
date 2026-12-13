find_package(Qt6 REQUIRED COMPONENTS Test)

qt_add_executable(tst_app tst_app.cpp)
target_link_libraries(tst_app PRIVATE app_core Qt6::Svg Qt6::Test)
if(NOT APPLE)
  # whether the desktop shows the notifications itself
  target_link_libraries(tst_app PRIVATE Qt6::DBus)
endif()
target_compile_definitions(tst_app PRIVATE FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/state.json"
  SETTINGS_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/settings.json"
  SHOWCASE="${CMAKE_CURRENT_SOURCE_DIR}/showcase.json"
  ICON="${PROJECT_SOURCE_DIR}/packaging/icon/tunneldeck.svg")
# the tests' texts are not the app's (Qt 6.7 and later look everywhere)
set_target_properties(tst_app PROPERTIES QT_EXCLUDE_FROM_TRANSLATION ON)
add_test(NAME tst_app COMMAND tst_app)
set_tests_properties(tst_app PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")

qt_add_executable(tst_keepup tst_keepup.cpp)
target_link_libraries(tst_keepup PRIVATE app_core Qt6::Test)
set_target_properties(tst_keepup PROPERTIES QT_EXCLUDE_FROM_TRANSLATION ON)
add_test(NAME tst_keepup COMMAND tst_keepup)

if(UNIX AND NOT APPLE AND Qt6WebEngineWidgets_FOUND)
  # Qt WebEngine, which draws without a display too
  qt_add_executable(tst_saml tst_saml.cpp)
  target_link_libraries(tst_saml PRIVATE app_core Qt6::Test)
  set_target_properties(tst_saml PROPERTIES QT_EXCLUDE_FROM_TRANSLATION ON)
  add_test(NAME tst_saml COMMAND tst_saml)
  set_tests_properties(tst_saml PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 180)
endif()
if(APPLE)
  # WebKit needs the real window system
  qt_add_executable(tst_saml tst_saml.cpp keys_mac.mm)
  set_source_files_properties(keys_mac.mm PROPERTIES COMPILE_OPTIONS -fobjc-arc)
  target_link_libraries(tst_saml PRIVATE app_core Qt6::Test "-framework AppKit")
  set_target_properties(tst_saml PROPERTIES QT_EXCLUDE_FROM_TRANSLATION ON)
  add_test(NAME tst_saml COMMAND tst_saml)
  set_tests_properties(tst_saml PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=cocoa" TIMEOUT 180)
endif()
