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
import Crypto
import _CryptoExtras

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

protocol PublicKey: Sendable {
    var algorithm: COSEAlgorithmIdentifier { get }
    /// Verify a signature was signed with the private key corresponding to the public key.
    func verify(signature: some DataProtocol, data: some DataProtocol) throws
}

enum CredentialPublicKey: Sendable {
    case okp(OKPPublicKey)
    case ec2(EC2PublicKey)
    case rsa(RSAPublicKeyData)

    var key: any PublicKey {
        switch self {
        case .okp(let key):
            return key
        case .ec2(let key):
            return key
        case .rsa(let key):
            return key
        }
    }

    init(publicKeyBytes: [UInt8]) throws {
        let publicKeyObject: CBOR
        do {
            publicKeyObject = try CBOR.decode(publicKeyBytes, options: CBORDecodingOptions(maximumDepth: 16))
        } catch {
            throw WebAuthnError.badPublicKeyBytes
        }

        // The credential public key is always a COSE_Key (WebAuthn §6.5.1),
        // U2F authenticators included: the client converts their raw key. The
        // raw 0x04 || x || y form only exists when a relying party builds it
        // from this COSE_Key to verify a `fido-u2f` attestation (§8.6).
        // There used to be a branch here treating a leading 0x04 as a raw U2F
        // key. A real one never reached it (65 raw bytes are not one CBOR item,
        // so the decode above throws), but a one-byte key of 0x04 decodes as the
        // integer 4, and slicing 65 bytes out of it crashed the relying party.

        guard let keyTypeRaw = publicKeyObject[COSEKey.kty.cbor],
            case .unsignedInt(let keyTypeInt) = keyTypeRaw,
            let keyType = COSEKeyType(rawValue: keyTypeInt)
        else {
            throw WebAuthnError.invalidKeyType
        }

        guard let algorithmRaw = publicKeyObject[COSEKey.alg.cbor],
            case .negativeInt(let algorithmNegative) = algorithmRaw
        else {
            throw WebAuthnError.invalidAlgorithm
        }
        // CBOR stores a negative integer as its distance below -1: `.negativeInt(n)` is -1 - n.
        guard let algorithm = COSEAlgorithmIdentifier(rawValue: -1 - Int(algorithmNegative)) else {
            throw WebAuthnError.unsupportedCOSEAlgorithm
        }

        switch keyType {
        case .ellipticKey:
            self = try .ec2(EC2PublicKey(publicKeyObject: publicKeyObject, algorithm: algorithm))
        case .rsaKey:
            self = try .rsa(RSAPublicKeyData(publicKeyObject: publicKeyObject, algorithm: algorithm))
        case .octetKey:
            self = try .okp(OKPPublicKey(publicKeyObject: publicKeyObject, algorithm: algorithm))
        }
    }

    /// Verify a signature was signed with the private key corresponding to the provided public key.
    func verify(signature: some DataProtocol, data: some DataProtocol) throws {
        try key.verify(signature: signature, data: data)
    }
}

struct EC2PublicKey: PublicKey, Sendable {
    let algorithm: COSEAlgorithmIdentifier
    /// The curve on which we derive the signature from.
    let curve: COSECurve
    /// A byte string 32 bytes in length that holds the x coordinate of the key.
    let xCoordinate: [UInt8]
    /// A byte string 32 bytes in length that holds the y coordinate of the key.
    let yCoordinate: [UInt8]

    var rawRepresentation: [UInt8] { xCoordinate + yCoordinate }

    init(algorithm: COSEAlgorithmIdentifier, curve: COSECurve, xCoordinate: [UInt8], yCoordinate: [UInt8]) {
        self.algorithm = algorithm
        self.curve = curve
        self.xCoordinate = xCoordinate
        self.yCoordinate = yCoordinate
    }

    init(publicKeyObject: CBOR, algorithm: COSEAlgorithmIdentifier) throws(WebAuthnError) {
        self.algorithm = algorithm

        // Curve is key -1, X Coordinate is key -2 and Y Coordinate is key -3, which CBOR stores
        // as `.negativeInt(0)`, `.negativeInt(1)` and `.negativeInt(2)`.
        guard let curveRaw = publicKeyObject[COSEKey.crv.cbor],
            case .unsignedInt(let curve) = curveRaw,
            let coseCurve = COSECurve(rawValue: curve)
        else {
            throw .invalidCurve
        }
        self.curve = coseCurve

        guard let xCoordRaw = publicKeyObject[COSEKey.x.cbor],
            case .byteString(let xCoordinateBytes) = xCoordRaw
        else {
            throw .invalidXCoordinate
        }
        xCoordinate = xCoordinateBytes
        guard let yCoordRaw = publicKeyObject[COSEKey.y.cbor],
            case .byteString(let yCoordinateBytes) = yCoordRaw
        else {
            throw .invalidYCoordinate
        }
        yCoordinate = yCoordinateBytes
    }

    func verify(signature: some DataProtocol, data: some DataProtocol) throws {
        switch algorithm {
        case .algES256:
            let ecdsaSignature = try P256.Signing.ECDSASignature(derRepresentation: signature)
            guard
                try P256.Signing.PublicKey(rawRepresentation: rawRepresentation)
                    .isValidSignature(ecdsaSignature, for: data)
            else {
                throw WebAuthnError.invalidSignature
            }
        case .algES384:
            let ecdsaSignature = try P384.Signing.ECDSASignature(derRepresentation: signature)
            guard
                try P384.Signing.PublicKey(rawRepresentation: rawRepresentation)
                    .isValidSignature(ecdsaSignature, for: data)
            else {
                throw WebAuthnError.invalidSignature
            }
        case .algES512:
            let ecdsaSignature = try P521.Signing.ECDSASignature(derRepresentation: signature)
            guard
                try P521.Signing.PublicKey(rawRepresentation: rawRepresentation)
                    .isValidSignature(ecdsaSignature, for: data)
            else {
                throw WebAuthnError.invalidSignature
            }
        default:
            throw WebAuthnError.unsupportedCredentialPublicKeyAlgorithm
        }
    }
}

struct RSAPublicKeyData: PublicKey, Sendable {
    let algorithm: COSEAlgorithmIdentifier
    // swiftlint:disable:next identifier_name
    let n: [UInt8]
    // swiftlint:disable:next identifier_name
    let e: [UInt8]

    var rawRepresentation: [UInt8] { n + e }

    init(publicKeyObject: CBOR, algorithm: COSEAlgorithmIdentifier) throws(WebAuthnError) {
        self.algorithm = algorithm

        guard let nRaw = publicKeyObject[COSEKey.n.cbor],
            case .byteString(let nBytes) = nRaw
        else {
            throw .invalidModulus
        }
        n = nBytes

        guard let eRaw = publicKeyObject[COSEKey.e.cbor],
            case .byteString(let eBytes) = eRaw
        else {
            throw .invalidExponent
        }
        e = eBytes
    }

    func verify(signature: some DataProtocol, data: some DataProtocol) throws {
        let rsaSignature = _RSA.Signing.RSASignature(rawRepresentation: signature)

        var rsaPadding: _RSA.Signing.Padding
        switch algorithm {
        case .algRS1, .algRS256, .algRS384, .algRS512:
            rsaPadding = .insecurePKCS1v1_5
        case .algPS256, .algPS384, .algPS512:
            rsaPadding = .PSS
        default:
            throw WebAuthnError.unsupportedCOSEAlgorithmForRSAPublicKey
        }

        let publicKey = try _RSA.Signing.PublicKey(n: n, e: e)
        guard publicKey.isValidSignature(rsaSignature, for: data, padding: rsaPadding)
        else { throw WebAuthnError.invalidSignature }
    }
}

struct OKPPublicKey: PublicKey, Sendable {
    let algorithm: COSEAlgorithmIdentifier
    let curve: COSECurve
    /// The public key bytes (32 bytes for Ed25519).
    let publicKeyBytes: [UInt8]

    init(publicKeyObject: CBOR, algorithm: COSEAlgorithmIdentifier) throws(WebAuthnError) {
        self.algorithm = algorithm
        guard let curveRaw = publicKeyObject[COSEKey.crv.cbor],
            case .unsignedInt(let curve) = curveRaw,
            let coseCurve = COSECurve(rawValue: curve)
        else {
            throw .invalidCurve
        }
        self.curve = coseCurve
        guard let xCoordRaw = publicKeyObject[COSEKey.x.cbor],
            case .byteString(let publicKeyBytes) = xCoordRaw
        else {
            throw .invalidXCoordinate
        }
        // Reject malformed keys at registration time rather than on first authentication.
        switch coseCurve {
        case .ed25519:
            guard (try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyBytes)) != nil else {
                throw .invalidXCoordinate
            }
        default:
            throw .invalidCurve
        }
        self.publicKeyBytes = publicKeyBytes
    }

    func verify(signature: some DataProtocol, data: some DataProtocol) throws {
        guard algorithm == .algEdDSA else {
            throw WebAuthnError.unsupportedCredentialPublicKeyAlgorithm
        }
        switch curve {
        case .ed25519:
            let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: publicKeyBytes)
            guard publicKey.isValidSignature(signature, for: data) else {
                throw WebAuthnError.invalidSignature
            }
        default:
            throw WebAuthnError.invalidCurve
        }
    }
}
