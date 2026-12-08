# The installed layout on Linux: the app and the command line tool in bin,
# the service and its installer beside each other, the unit for systemd.
set(TD_LIBEXEC ${CMAKE_INSTALL_FULL_LIBEXECDIR}/tunneldeck)
set(TD_SYSTEMD_UNITDIR ${CMAKE_INSTALL_PREFIX}/lib/systemd/system
  CACHE PATH "Where systemd's units go")

set(LIBEXEC ${TD_LIBEXEC})
set(BINDIR ${CMAKE_INSTALL_FULL_BINDIR})
set(TUNNELDECKD ${TD_LIBEXEC}/tunneldeckd)
foreach(file tunneldeckd.service install-service uninstall-service io.github.iagodpassos.tunneldeck.policy)
  configure_file(${file}.in ${CMAKE_CURRENT_BINARY_DIR}/${file} @ONLY)
endforeach()

install(PROGRAMS $<TARGET_FILE:TunnelDeck> DESTINATION ${CMAKE_INSTALL_BINDIR} RENAME tunneldeck)
install(PROGRAMS $<TARGET_FILE:tunneldeckctl> DESTINATION ${CMAKE_INSTALL_BINDIR})
install(PROGRAMS $<TARGET_FILE:tunneldeckd>
  ${CMAKE_CURRENT_BINARY_DIR}/install-service ${CMAKE_CURRENT_BINARY_DIR}/uninstall-service
  DESTINATION ${CMAKE_INSTALL_LIBEXECDIR}/tunneldeck)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/tunneldeckd.service DESTINATION ${TD_SYSTEMD_UNITDIR})
# polkit reads /usr/share alone: from another prefix, pkexec says it its own way
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/io.github.iagodpassos.tunneldeck.policy
  DESTINATION ${CMAKE_INSTALL_DATADIR}/polkit-1/actions)
install(FILES io.github.iagodpassos.tunneldeck.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES ${PROJECT_SOURCE_DIR}/packaging/icon/tunneldeck.svg
  DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps
  RENAME io.github.iagodpassos.tunneldeck.svg)
