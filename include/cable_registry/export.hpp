// Cable Attachment Registry — shared library export decoration.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.

#ifndef CABLE_REGISTRY_EXPORT_HPP
#define CABLE_REGISTRY_EXPORT_HPP

// A static build defines nothing and the macro expands to nothing. A shared
// build defines CABLE_REGISTRY_SHARED for the library and for its consumers. On
// Windows every symbol leaves the library through a module definition file
// (WINDOWS_EXPORT_ALL_SYMBOLS): an exported class with members of the standard
// library is warning C4251, which is an error here.
#if defined(CABLE_REGISTRY_SHARED) && !defined(_WIN32)
#define CABLE_REGISTRY_API __attribute__((visibility("default")))
#else
#define CABLE_REGISTRY_API
#endif

#endif // CABLE_REGISTRY_EXPORT_HPP
