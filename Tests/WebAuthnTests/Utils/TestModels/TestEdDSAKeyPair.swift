//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift WebAuthn open source project
//
// Copyright (c) 2026 the Swift WebAuthn project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import WebAuthn

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

struct TestEdDSAKeyPair: TestSigner {
    static let privateKeyRaw: [UInt8] = Array(repeating: 0x42, count: 32)

    static var privateKey: Curve25519.Signing.PrivateKey {
        try! Curve25519.Signing.PrivateKey(rawRepresentation: privateKeyRaw)
    }

    static var publicKeyXCoordinate: [UInt8] {
        Array(privateKey.publicKey.rawRepresentation)
    }

    static func sign(data: Data) throws -> [UInt8] {
        Array(try privateKey.signature(for: data))
    }

    static var signature: [UInt8] {
        get throws {
            let authenticatorData = TestAuthDataBuilder()
                .validAuthenticationMock()
                .buildAsBase64URLEncoded()

            let clientData: Data = TestClientDataJSON(type: "webauthn.get").jsonData
            let clientDataHash = SHA256.hash(data: clientData)
            let rawAuthenticatorData = authenticatorData.urlDecoded.decoded!
            let signatureBase = rawAuthenticatorData + clientDataHash

            return try sign(data: signatureBase)
        }
    }
}

extension TestKeyConfiguration {
    static let eddsa = TestKeyConfiguration(
        signer: TestEdDSAKeyPair.self,
        credentialPublicKeyBuilder: TestCredentialPublicKeyBuilder().validMockEdDSA(),
        authDataBuilder: TestAuthDataBuilder().validMockEdDSA(),
        attestationObjectBuilder: TestAttestationObjectBuilder().validMockEdDSA()
    )
}
