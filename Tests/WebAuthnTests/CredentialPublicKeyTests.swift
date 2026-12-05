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

import CBOR
import Testing

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

@testable import WebAuthn

struct CredentialPublicKeyTests {
    // Every input of up to two bytes, which is where a short-input indexing bug
    // like the old U2F branch (a one-byte 0x04 key sliced as if it were 65 bytes)
    // lives. None is a valid COSE key, so each must throw; a trap instead takes
    // the whole test run down, which is the point.
    @Test
    func shortInputsAreRejectedWithoutTrapping() {
        var accepted: [[UInt8]] = []
        func check(_ input: [UInt8]) {
            if (try? CredentialPublicKey(publicKeyBytes: input)) != nil { accepted.append(input) }
        }
        check([])
        for first in UInt8.min...UInt8.max {
            check([first])
            for second in UInt8.min...UInt8.max {
                check([first, second])
            }
        }
        #expect(accepted.isEmpty, "accepted as keys: \(accepted.prefix(5))")
    }

    @Test
    func validEdDSAKeyIsAccepted() throws {
        let bytes = TestCredentialPublicKeyBuilder().validMockEdDSA().buildAsByteArray()
        guard case .okp = try CredentialPublicKey(publicKeyBytes: bytes) else {
            Issue.record("expected an OKP key")
            return
        }
    }

    @Test(arguments: [0, 31, 33, 64])
    func eddsaKeyWithWrongLengthIsRejected(length: Int) {
        let bytes = TestCredentialPublicKeyBuilder().validMockEdDSA()
            .xCoordinate(Array(repeating: 0x01, count: length))
            .buildAsByteArray()
        #expect(throws: WebAuthnError.invalidXCoordinate) {
            try CredentialPublicKey(publicKeyBytes: bytes)
        }
    }

    @Test
    func okpKeyWithNonEdwardsCurveIsRejected() {
        let bytes = TestCredentialPublicKeyBuilder().validMockEdDSA().crv(.p256).buildAsByteArray()
        #expect(throws: WebAuthnError.invalidCurve) {
            try CredentialPublicKey(publicKeyBytes: bytes)
        }
    }

    // MARK: - Curve validation

    static let invalidCurveValues: [CBOR?] = [
        nil,  // missing
        .unsignedInt(999),  // unknown curve
        .negativeInt(0),  // wrong CBOR type
        .byteString([0x06]),  // wrong CBOR type
    ]

    @Test(arguments: invalidCurveValues)
    func okpKeyWithInvalidCurveIsRejected(crv: CBOR?) {
        var builder = TestCredentialPublicKeyBuilder().validMockEdDSA()
        builder.wrapped.crv = crv
        #expect(throws: WebAuthnError.invalidCurve) {
            try CredentialPublicKey(publicKeyBytes: builder.buildAsByteArray())
        }
    }

    @Test(arguments: invalidCurveValues)
    func ec2KeyWithInvalidCurveIsRejected(crv: CBOR?) {
        var builder = TestCredentialPublicKeyBuilder().validMockECDSA()
        builder.wrapped.crv = crv
        #expect(throws: WebAuthnError.invalidCurve) {
            try CredentialPublicKey(publicKeyBytes: builder.buildAsByteArray())
        }
    }

    // MARK: - OKP x coordinate

    @Test(arguments: [nil, CBOR.unsignedInt(1), CBOR.negativeInt(0)] as [CBOR?])
    func okpKeyWithMissingOrNonByteStringXCoordinateIsRejected(x: CBOR?) {
        var builder = TestCredentialPublicKeyBuilder().validMockEdDSA()
        builder.wrapped.xCoordinate = x
        #expect(throws: WebAuthnError.invalidXCoordinate) {
            try CredentialPublicKey(publicKeyBytes: builder.buildAsByteArray())
        }
    }

    // MARK: - Signature verification

    @Test(arguments: [
        TestKeyConfiguration.ecdsa,
        TestKeyConfiguration.rsa,
        TestKeyConfiguration.eddsa,
    ])
    func validSignatureIsAccepted(keyConfiguration: TestKeyConfiguration) throws {
        let data = Data("signed message".utf8)
        let key = try CredentialPublicKey(publicKeyBytes: keyConfiguration.credentialPublicKey)
        try key.verify(signature: try keyConfiguration.signer.sign(data: data), data: data)
    }

    @Test(arguments: [
        TestKeyConfiguration.ecdsa,
        TestKeyConfiguration.rsa,
        TestKeyConfiguration.eddsa,
    ])
    func signatureOverDifferentDataIsRejected(keyConfiguration: TestKeyConfiguration) throws {
        let key = try CredentialPublicKey(publicKeyBytes: keyConfiguration.credentialPublicKey)
        let signature = try keyConfiguration.signer.sign(data: Data("signed message".utf8))
        #expect(throws: WebAuthnError.invalidSignature) {
            try key.verify(signature: signature, data: Data("tampered message".utf8))
        }
    }

    @Test
    func eddsaSignatureWithWrongLengthIsRejected() throws {
        let data = Data("signed message".utf8)
        let key = try CredentialPublicKey(publicKeyBytes: TestKeyConfiguration.eddsa.credentialPublicKey)
        let signature = try TestEdDSAKeyPair.sign(data: data)
        #expect(throws: WebAuthnError.invalidSignature) {
            try key.verify(signature: signature.dropLast(), data: data)
        }
    }

    @Test
    func okpKeyWithNonEdDSAAlgorithmFailsVerification() throws {
        let bytes = TestCredentialPublicKeyBuilder().validMockEdDSA().alg(.algES256).buildAsByteArray()
        let key = try CredentialPublicKey(publicKeyBytes: bytes)
        let data = Data("signed message".utf8)
        #expect(throws: WebAuthnError.unsupportedCredentialPublicKeyAlgorithm) {
            try key.verify(signature: try TestEdDSAKeyPair.sign(data: data), data: data)
        }
    }

    // MARK: - COSEAlgorithmIdentifier

    @Test
    func eddsaHashAndCompareAlwaysFails() {
        let data = Data("message".utf8)
        #expect(!COSEAlgorithmIdentifier.algEdDSA.hashAndCompare(data: data, to: data))
        #expect(!COSEAlgorithmIdentifier.algEdDSA.hashAndCompare(data: Data(), to: Data()))
    }
}
