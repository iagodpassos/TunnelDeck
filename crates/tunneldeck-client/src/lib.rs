//! Everything that runs as the user, shared by the app and by
//! `tunneldeckctl`: profiles, credentials, the audit and the connection to
//! the root service.

pub mod app_link;
pub mod clean;
pub mod collect;
pub mod connect;
pub mod credential;
pub mod doctor;
pub mod ffi;
pub mod history;
pub mod license;
pub mod onepassword;
pub mod ovpn;
pub mod paths;
pub mod run;
pub mod saml;
pub mod service;
pub mod settings;
pub mod store;
pub mod update;
pub mod vault;
