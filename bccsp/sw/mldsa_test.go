package sw

import (
	"testing"
)

// read the public key from the PEM file
func TestMldsaSigner_Config(t *testing.T) {
	signer := &MldsaSigner{}
	signer.InitWithParams(true, 65, false, false)
	if !signer.Enabled {
		t.Fatal("Signer should be enabled")
	}
	if signer.Mode != 65 {
		t.Fatalf("Signer mode should be 65, got %d", signer.Mode)
	}
	signer.InitWithParams(false, 44, false, false)
	if signer.Enabled {
		t.Fatal("Signer should be disabled")
	}
	if signer.Mode != 44 {
		t.Fatalf("Signer mode should be 44, got %d", signer.Mode)
	}
}

func TestMldsaSigner_Sign(t *testing.T) {
	signer := &MldsaSigner{}
	signer.InitWithParams(true, 65, false, false)
	message := []byte("Hello, World!")
	signature, err := signer.Sign(message)
	if err != nil {
		t.Fatalf("Failed to sign message: %v", err)
	}
	if len(signature) == 0 {
		t.Fatal("Signature should not be empty")
	}
	ok, err := signer.Verify(signature, message)
	if err != nil {
		t.Fatalf("Failed to verify signature: %v", err)
	}
	if !ok {
		t.Fatal("Signature should be valid")
	}
	message2 := []byte("Hello, World!2")
	ok, err = signer.Verify(signature, message2)
	if err != nil {
		t.Fatalf("Failed to verify signature: %v", err)
	}
	if ok {
		t.Fatal("Signature should not be valid")
	}
}

func TestMldsaSigner_SignLengthCheck(t *testing.T) {
	getSignature := func(mode int) ([]byte, error) {
		signer := &MldsaSigner{}
		signer.InitWithParams(true, mode, false, false)
		message := []byte("Hello, World!")
		return signer.Sign(message)
	}

	signature44, err := getSignature(44)
	if err != nil {
		t.Fatalf("Failed to sign with mode 44: %v", err)
	}
	if len(signature44) != 2420 {
		t.Fatalf("Signature length for ML-DSA 44 should be 2420, got %d", len(signature44))
	}
	signature65, err := getSignature(65)
	if err != nil {
		t.Fatalf("Failed to sign with mode 65: %v", err)
	}
	if len(signature65) != 3309 {
		t.Fatalf("Signature length for ML-DSA 65 should be 3309, got %d", len(signature65))
	}
	signature87, err := getSignature(87)
	if err != nil {
		t.Fatalf("Failed to sign with mode 87: %v", err)
	}
	if len(signature87) != 4627 {
		t.Fatalf("Signature length for ML-DSA 87 should be 4627, got %d", len(signature87))
	}
}

func TestMldsaSigner_ZeroData(t *testing.T) {
	signer := &MldsaSigner{}
	signer.InitWithParams(true, 65, true, false)
	message := []byte("Hello, World!")
	fakeEcdsaSignature := []byte("FakeECDSASignature")
	// Simulate the ECDSA signature part
	signature, err := signer.HybridSign(message, fakeEcdsaSignature)
	if err != nil {
		t.Fatalf("Failed to sign message: %v", err)
	}
	_, mldsaSignature, err := signer.SplitSignature(signature)
	if err != nil {
		t.Fatalf("Failed to split signature: %v", err)
	}
	if len(mldsaSignature) != 0 {
		t.Fatal("MLDSA signature should be empty in ZeroData mode")
	}
	ok, err := signer.Verify(mldsaSignature, message)
	if err != nil {
		t.Fatalf("Failed to verify signature: %v", err)
	}
	if !ok {
		t.Fatal("Signature should be valid in ZeroData mode")
	}
}

func TestMldsaSigner_DataOnly(t *testing.T) {
	signer := &MldsaSigner{}
	signer.InitWithParams(true, 65, false, true)
	message := []byte("Simulated Transaction Data")
	signature, err := signer.Sign(message)
	if err != nil {
		t.Fatalf("Failed to sign message: %v", err)
	}
	if len(signature) == 0 {
		t.Fatal("MLDSA signature should not be empty in DataOnly mode")
	}
	// Compare mldsaSignature with signer.SimuSignatureData
	if string(signature) != string(signer.SimuSignatureData) {
		t.Fatal("MLDSA signature does not match simulated signature in DataOnly mode")
	}
	ok, err := signer.Verify(signature, message)
	if err != nil {
		t.Fatalf("Failed to verify signature: %v", err)
	}
	if !ok {
		t.Fatal("Signature should be valid in DataOnly mode")
	}
}
