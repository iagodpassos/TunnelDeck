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
install(FILES ${PROJECT_SOURCE_DIR}/LICENSE ${PROJECT_SOURCE_DIR}/THIRD-PARTY-NOTICES.txt
  DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/tunneldeck)
install(FILES ${PROJECT_SOURCE_DIR}/packaging/icon/tunneldeck.svg
  DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps
  RENAME io.github.iagodpassos.tunneldeck.svg)

# A .deb for Debian and Ubuntu, from what is installed above, made by CPack
# rather than a Debian source package (Debian's Rust is older than this
# needs):
#   cmake -B build-deb -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr -DBUILD_TESTING=OFF
#   cmake --build build-deb && (cd build-deb && cpack -G DEB)
foreach(script postinst prerm postrm)
  configure_file(debian/${script}.in ${CMAKE_CURRENT_BINARY_DIR}/debian/${script} @ONLY
    FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
endforeach()
configure_file(debian/triggers ${CMAKE_CURRENT_BINARY_DIR}/debian/triggers COPYONLY)

set(CPACK_GENERATOR DEB)
set(CPACK_PACKAGE_NAME tunneldeck)
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_CONTACT "Iago Passos <autritsolucoes@gmail.com>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Connect and disconnect your VPNs from the tray")
# after the summary, which CPack puts first
set(CPACK_DEBIAN_PACKAGE_DESCRIPTION "TunnelDeck connects the VPNs of several clients side by side, each with
its own routes and its own split DNS: OpenVPN (WatchGuard included),
FortiGate SSL VPN, IPsec with a pre-shared key (IKEv1 with XAuth, or
IKEv2), Cisco Secure Access (SAML) and SonicWall SSL VPN. A service run by
systemd applies the routes and the DNS; the app and tunneldeckctl drive it.")
set(CPACK_DEBIAN_PACKAGE_HOMEPAGE "https://github.com/iagodpassos/TunnelDeck")
set(CPACK_DEBIAN_PACKAGE_SECTION net)
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
# whatever the umask of who builds it: install-service refuses a program in a
# folder that others than root may write
set(CPACK_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS
  OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
# the libraries, Qt's among them, by dpkg-shlibdeps
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_DEPENDS "pkexec, polkitd, systemd")
# qt6-translations-l10n: Qt's own words, as on its dialogs' buttons, in Portuguese
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "openvpn, openconnect, ppp, qt6-translations-l10n")
# strongswan-charon brings strongswan-starter, whose own charon would keep
# TunnelDeck's from running: chosen by hand, with the starter stopped. And
# installing systemd-resolved while the system runs can leave it without DNS
# until a restart.
set(CPACK_DEBIAN_PACKAGE_SUGGESTS
  "systemd-resolved, strongswan-charon, strongswan-swanctl, libcharon-extauth-plugins, libcharon-extra-plugins")
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
  ${CMAKE_CURRENT_BINARY_DIR}/debian/postinst ${CMAKE_CURRENT_BINARY_DIR}/debian/prerm
  ${CMAKE_CURRENT_BINARY_DIR}/debian/postrm ${CMAKE_CURRENT_BINARY_DIR}/debian/triggers)
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION ON)
include(CPack)
