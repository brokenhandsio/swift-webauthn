//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift WebAuthn open source project
//
// Copyright (c) 2022 the Swift WebAuthn project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

#if Configuration
import Configuration
import Testing
import WebAuthn

struct WebAuthnManagerConfigurationTests {
    @Test
    @available(macOS 15.0, iOS 18.0, watchOS 11.0, tvOS 18.0, visionOS 2.0, *)
    func initReadsAllKeys() throws {
        let config = ConfigReader(
            provider: InMemoryProvider(values: [
                "relyingPartyID": "example.com",
                "relyingPartyName": "Example",
                "relyingPartyOrigin": "https://example.com",
            ])
        )

        let configuration = try WebAuthnManager.Configuration(config: config)

        #expect(configuration.relyingPartyID == "example.com")
        #expect(configuration.relyingPartyName == "Example")
        #expect(configuration.relyingPartyOrigin == "https://example.com")
    }

    @Test
    @available(macOS 15.0, iOS 18.0, watchOS 11.0, tvOS 18.0, visionOS 2.0, *)
    func initThrowsWhenAKeyIsMissing() {
        let config = ConfigReader(
            provider: InMemoryProvider(values: [
                "relyingPartyID": "example.com",
                "relyingPartyName": "Example",
            ])
        )

        #expect(throws: (any Error).self) {
            try WebAuthnManager.Configuration(config: config)
        }
    }
}
#endif
