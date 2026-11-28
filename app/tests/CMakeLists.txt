find_package(Qt6 REQUIRED COMPONENTS Test)

qt_add_executable(tst_app tst_app.cpp)
target_link_libraries(tst_app PRIVATE app_core Qt6::Test)
target_compile_definitions(tst_app PRIVATE FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/state.json")
add_test(NAME tst_app COMMAND tst_app)
set_tests_properties(tst_app PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
