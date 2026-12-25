package technitium

import (
	"errors"
	"strconv"
)

// This file is written by hand, beside the generated ones: what signing a zone and adding a key to it take, checked before it is sent.

// The algorithms a zone is signed with, how it proves a name does not exist, and the two kinds of key.
const (
	AlgorithmRSA   = "RSA"
	AlgorithmECDSA = "ECDSA"
	AlgorithmEDDSA = "EDDSA"

	ProofNSEC  = "NSEC"
	ProofNSEC3 = "NSEC3"

	KeySigningKey  = "KeySigningKey"
	ZoneSigningKey = "ZoneSigningKey"
)

// KeyOptions are the algorithm of a key: RSA with a hash algorithm, SHA256 or SHA512, or ECDSA or EDDSA with a curve, P256 or P384 and ED25519 or
// ED448.
type KeyOptions struct {
	Algorithm     string
	HashAlgorithm string
	Curve         string
}

// check errors for an algorithm without what it takes.
func (k KeyOptions) check(path string) error {
	switch {
	case k.Algorithm == "":
		return errors.New(path + ": which algorithm: RSA, ECDSA or EDDSA")
	case k.Algorithm == AlgorithmRSA && k.HashAlgorithm == "":
		return errors.New(path + ": RSA takes a hash algorithm: SHA256 or SHA512")
	case k.Algorithm != AlgorithmRSA && k.Curve == "":
		return errors.New(path + ": " + k.Algorithm + " takes a curve: P256 or P384 for ECDSA, ED25519 or ED448 for EDDSA")
	default:
		return nil
	}
}

// Signing is how a zone is signed: the keys it is made with, or the PEM of keys it is given, and how it proves a name does not exist.
type Signing struct {
	KeyOptions

	// KSKKeySize and ZSKKeySize are the size of each RSA key made, in bits
	KSKKeySize, ZSKKeySize int
	// PEMKSKPrivateKey and PEMZSKPrivateKey are keys of one's own, in place of keys made
	PEMKSKPrivateKey, PEMZSKPrivateKey string
	// DNSKeyTTL is the TTL of the zone's DNSKEY records, in seconds
	DNSKeyTTL int
	// ZSKRolloverDays is how often the zone signing key is replaced, never with 0
	ZSKRolloverDays *int
	// NXProof is NSEC or NSEC3; Iterations and SaltLength are NSEC3's
	NXProof                string
	Iterations, SaltLength int
}

// Options are the signing of zone as the server takes it.
func (s Signing) Options(zone string) (SignZoneOptions, error) {
	const path = "zones/dnssec/sign"
	if zone == "" {
		return SignZoneOptions{}, errors.New(path + ": which zone")
	}
	if err := s.check(path); err != nil {
		return SignZoneOptions{}, err
	}
	if s.Algorithm == AlgorithmRSA && (s.KSKKeySize == 0 || s.ZSKKeySize == 0) && (s.PEMKSKPrivateKey == "" || s.PEMZSKPrivateKey == "") {
		return SignZoneOptions{}, errors.New(path + ": RSA takes a size for each key it is to make: 2048 for the key signing key and 1024 or more for the zone signing key")
	}
	out := SignZoneOptions{Zone: zone, Algorithm: s.Algorithm, HashAlgorithm: s.HashAlgorithm, Curve: s.Curve, PemKskPrivateKey: s.PEMKSKPrivateKey, PemZskPrivateKey: s.PEMZSKPrivateKey, NxProof: s.NXProof, ZskRolloverDays: s.ZSKRolloverDays}
	if s.KSKKeySize != 0 {
		out.KskKeySize = new(s.KSKKeySize)
	}
	if s.ZSKKeySize != 0 {
		out.ZskKeySize = new(s.ZSKKeySize)
	}
	if s.DNSKeyTTL != 0 {
		out.DnsKeyTtl = strconv.Itoa(s.DNSKeyTTL)
	}
	if s.NXProof == ProofNSEC3 {
		out.Iterations, out.SaltLength = new(s.Iterations), new(s.SaltLength)
	}

	return out, nil
}

// NewSigningKey is a key added to a signed zone: made by the server, or one's own as PEM.
type NewSigningKey struct {
	KeyOptions

	// KeyType is KeySigningKey or ZoneSigningKey
	KeyType string
	// KeySize is the size of an RSA key made, in bits
	KeySize       int
	PEMPrivateKey string
	// RolloverDays is how often the key is replaced, never with 0
	RolloverDays *int
}

// Options are the key added to zone as the server takes it.
func (k NewSigningKey) Options(zone string) (AddPrivateKeyOptions, error) {
	const path = "zones/dnssec/properties/addPrivateKey"
	if zone == "" || k.KeyType == "" {
		return AddPrivateKeyOptions{}, errors.New(path + ": which zone, and a KeySigningKey or a ZoneSigningKey")
	}
	if err := k.check(path); err != nil {
		return AddPrivateKeyOptions{}, err
	}
	if k.Algorithm == AlgorithmRSA && k.KeySize == 0 && k.PEMPrivateKey == "" {
		return AddPrivateKeyOptions{}, errors.New(path + ": RSA takes the size of the key to make, in bits")
	}
	out := AddPrivateKeyOptions{Zone: zone, KeyType: k.KeyType, Algorithm: k.Algorithm, HashAlgorithm: k.HashAlgorithm, Curve: k.Curve, PemPrivateKey: k.PEMPrivateKey, RolloverDays: k.RolloverDays}
	if k.KeySize != 0 {
		out.KeySize = new(k.KeySize)
	}

	return out, nil
}

// KeyRollover is how often the key with keyTag in zone is replaced, every 1 to 365 days or never with 0.
func KeyRollover(zone string, keyTag, rolloverDays int) (UpdatePrivateKeyOptions, error) {
	const path = "zones/dnssec/properties/updatePrivateKey"
	if zone == "" || keyTag <= 0 {
		return UpdatePrivateKeyOptions{}, errors.New(path + ": which zone, and which key by its tag")
	}
	if rolloverDays < 0 || rolloverDays > 365 {
		return UpdatePrivateKeyOptions{}, errors.New(path + ": a key is replaced every 1 to 365 days, or never with 0")
	}

	return UpdatePrivateKeyOptions{Zone: zone, KeyTag: new(keyTag), RolloverDays: new(rolloverDays)}, nil
}
