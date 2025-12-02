package sw

import (
	"crypto"
	"crypto/rand"
	_ "embed"
	"encoding/pem"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/hyperledger/fabric/common/flogging"
)

type MldsaSigner struct {
	Enabled           bool
	Mode              int  // 44, 65, 87
	ZeroData          bool // if true, put zero length signature in HSF, simulate signing and verification with constant digest and signature
	DataOnly          bool // if true, skip signing or verification computing, only insert the expected size of signature for the mode
	PubKey44          mldsa44.PublicKey
	PubKey65          mldsa65.PublicKey
	PubKey87          mldsa87.PublicKey
	PrivKey44         mldsa44.PrivateKey
	PrivKey65         mldsa65.PrivateKey
	PrivKey87         mldsa87.PrivateKey
	SimuSignatureData []byte
	SimuDigestData    []byte
}

const (
	configPath = "/var/hyperledger/mldsa"
)

var mldsaLogger = flogging.MustGetLogger("mldsa")

//go:embed mldsa44-cert.pem
var mldsa44CertPem []byte

//go:embed mldsa65-cert.pem
var mldsa65CertPem []byte

//go:embed mldsa87-cert.pem
var mldsa87CertPem []byte

func ReadMldsaSetting() (enabled bool, mode int, zeroData bool, dataOnly bool) {
	if _, err := os.Stat(configPath + "/setting"); err == nil {
		settgingFile, err := os.ReadFile(configPath + "/setting")
		if err != nil {
			panic("failed to read setting file")
		}
		// split with ,
		settingString := strings.TrimSpace(string(settgingFile))
		mldsaLogger.Info("MLDSA Signer setting: " + settingString)
		parts := strings.Split(settingString, ",")
		enabled = parts[0] == "ENABLE"
		mode, err = strconv.Atoi(parts[1])
		if err != nil {
			panic("invalid MLDSA mode in setting file")
		}
		if strings.Contains(settingString, "ZERODATA") {
			zeroData = true
		}
		if strings.Contains(settingString, "DATAONLY") {
			dataOnly = true
		}
	}
	return
}

func readKeyBytesFromPem(pemPath string) ([]byte, error) {
	pemStr, err := os.ReadFile(pemPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemStr)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	return block.Bytes, nil
}

func (s *MldsaSigner) Init() {
	enabled, mode, zeroData, dataOnly := ReadMldsaSetting()
	s.InitWithParams(enabled, mode, zeroData, dataOnly)
}

func (s *MldsaSigner) InitWithParams(enabled bool, mode int, zeroData bool, dataOnly bool) {
	// println("Initializing MLDSA Signer")
	s.Enabled = enabled
	s.Mode = mode
	s.ZeroData = zeroData
	s.DataOnly = dataOnly

	// prepare simuation digest and signature data
	simuMessage := "Hello, World!"
	s.SimuDigestData = crypto.SHA256.New().Sum([]byte(simuMessage))

	keyFiles := []string{"pubkey44.pem", "privkey44.pem", "pubkey65.pem", "privkey65.pem", "pubkey87.pem", "privkey87.pem"}
	for _, keyFile := range keyFiles {
		if _, err := os.Stat(configPath + "/" + keyFile); err == nil {
			bytes, err := readKeyBytesFromPem(configPath + "/" + keyFile)
			if err != nil {
				panic("failed to read public key")
			}
			switch keyFile {
			case "pubkey44.pem":
				pubKey44 := new(mldsa44.PublicKey)
				err = pubKey44.UnmarshalBinary(bytes)
				if err != nil {
					panic("failed to unmarshal ML-DSA 44 public key")
				}
				s.PubKey44 = *pubKey44
			case "pubkey65.pem":
				pubKey65 := new(mldsa65.PublicKey)
				err = pubKey65.UnmarshalBinary(bytes)
				if err != nil {
					panic("failed to unmarshal ML-DSA 65 public key")
				}
				s.PubKey65 = *pubKey65
			case "pubkey87.pem":
				pubKey87 := new(mldsa87.PublicKey)
				err = pubKey87.UnmarshalBinary(bytes)
				if err != nil {
					panic("failed to unmarshal ML-DSA 87 public key")
				}
				s.PubKey87 = *pubKey87
			case "privkey44.pem":
				privKey44 := new(mldsa44.PrivateKey)
				err = privKey44.UnmarshalBinary(bytes)
				if err != nil {
					panic("failed to unmarshal ML-DSA 44 private key")
				}
				s.PrivKey44 = *privKey44
				if mode == 44 {
					s.SimuSignatureData, err = s.PrivKey44.Sign(rand.Reader, s.SimuDigestData, crypto.Hash(0))
					if err != nil {
						panic("failed to sign simulation data with ML-DSA 44 private key")
					}
				}
			case "privkey65.pem":
				privKey65 := new(mldsa65.PrivateKey)
				err = privKey65.UnmarshalBinary(bytes)
				if err != nil {
					panic("failed to unmarshal ML-DSA 65 private key")
				}
				s.PrivKey65 = *privKey65
				if mode == 65 {
					s.SimuSignatureData, err = s.PrivKey65.Sign(rand.Reader, s.SimuDigestData, crypto.Hash(0))
					if err != nil {
						panic("failed to sign simulation data with ML-DSA 65 private key")
					}
				}
			case "privkey87.pem":
				privKey87 := new(mldsa87.PrivateKey)
				err = privKey87.UnmarshalBinary(bytes)
				if err != nil {
					panic("failed to unmarshal ML-DSA 87 private key")
				}
				s.PrivKey87 = *privKey87
				if mode == 87 {
					s.SimuSignatureData, err = s.PrivKey87.Sign(rand.Reader, s.SimuDigestData, crypto.Hash(0))
					if err != nil {
						panic("failed to sign simulation data with ML-DSA 87 private key")
					}
				}
			}
		}
	}
	mldsaLogger.Infof("MLDSA Signer initialized - Enabled: %t, Mode %d, ZeroData: %t, DataOnly: %t", s.Enabled, s.Mode, s.ZeroData, s.DataOnly)
}

func (s *MldsaSigner) Sign(message []byte) ([]byte, error) {
	return s.HybridSign(message, nil)
}

func (s *MldsaSigner) HybridSign(digest []byte, ecdsaSignature []byte) ([]byte, error) {
	var signature []byte
	var err error

	// in DataOnly mode, we skip the actual signing and return the simulated signature
	if s.DataOnly {
		signature = s.SimuSignatureData
		mldsaLogger.Infof("** MLDSA Signer skip signing")
	} else {
		start := time.Now()
		switch s.Mode {
		case 44:
			signature, err = s.PrivKey44.Sign(rand.Reader, digest, crypto.Hash(0))
		case 65:
			signature, err = s.PrivKey65.Sign(rand.Reader, digest, crypto.Hash(0))
		case 87:
			signature, err = s.PrivKey87.Sign(rand.Reader, digest, crypto.Hash(0))
		default:
			err = errors.New("unsupported MLDSA mode")
		}
		if err != nil {
			return nil, err
		}
		mldsaLogger.Infof("** MLDSA Signer signed in %s", time.Since(start))

	}
	if ecdsaSignature == nil {
		return signature, nil
	}
	return s.CombinSignatures(ecdsaSignature, signature)
}

func (s *MldsaSigner) CombinSignatures(ecdsaSignature []byte, mldsaSignature []byte) ([]byte, error) {
	if !s.ZeroData && len(mldsaSignature) == 0 {
		return nil, errors.New("mldsaSignature is empty")
	}
	if len(ecdsaSignature) == 0 {
		return nil, errors.New("ecdsaSignature is empty")
	}
	// in ZeroData mode, we return an empty signature for MLDSA part
	if s.ZeroData {
		mldsaSignature = make([]byte, 0)
	} else if s.DataOnly {
		// in DataOnly mode, fill mldsaSignature with zeros to make it obvious in YAML
		for i := range mldsaSignature {
			mldsaSignature[i] = 0
		}
	}
	mldsaLogger.Debugf("** MLDSA singature Length: %d", len(mldsaSignature))
	combine := make([]byte, 6+len(ecdsaSignature)+len(mldsaSignature))
	combine[0] = 'H'
	combine[1] = 'B'
	combine[2] = byte(len(ecdsaSignature) >> 8)
	combine[3] = byte(len(ecdsaSignature))
	combine[4] = byte(len(mldsaSignature) >> 8)
	combine[5] = byte(len(mldsaSignature))
	copy(combine[6:], ecdsaSignature)
	copy(combine[6+len(ecdsaSignature):], mldsaSignature)
	return combine, nil
}

// SplitSignature splits the signature into ECDSA and MLDSA parts.
// If it's not a hybrid signature, it returns input as ECDSA signature and nil for MLDSA signature.
func (s *MldsaSigner) SplitSignature(signature []byte) ([]byte, []byte, error) {
	if len(signature) == 0 {
		return nil, nil, errors.New("signature is empty")
	}
	hybridMark := len(signature) > 6 && signature[0] == 'H' && signature[1] == 'B'
	if !hybridMark {
		return signature, nil, nil
	}
	ecdsaLen := int(signature[2])<<8 + int(signature[3])
	mldsaLen := int(signature[4])<<8 + int(signature[5])
	if len(signature) != 6+ecdsaLen+mldsaLen {
		return signature, nil, nil
	}
	ecdsaSignature := signature[6 : 6+ecdsaLen]
	mldsaSignature := signature[6+ecdsaLen : 6+ecdsaLen+mldsaLen]
	return ecdsaSignature, mldsaSignature, nil
}

func (v *MldsaSigner) Verify(signature []byte, digest []byte) (bool, error) {
	var valid bool
	var err error
	// in DataOnly mode, we skip the actual verification and return true
	if v.DataOnly {
		mldsaLogger.Infof("** MLDSA Signer skip verification")
		return true, nil
	}
	// in ZeroData mode, we use simulated signature and digest to verify
	if v.ZeroData && len(signature) == 0 {
		mldsaLogger.Infof("** MLDSA Signer use simulated signature and digest for verification")
		digest = v.SimuDigestData
		signature = v.SimuSignatureData
	}
	start := time.Now()
	switch v.Mode {
	case 44:
		valid = v.PubKey44.Scheme().Verify(&v.PubKey44, digest, signature, nil)
	case 65:
		valid = v.PubKey65.Scheme().Verify(&v.PubKey65, digest, signature, nil)
	case 87:
		valid = v.PubKey87.Scheme().Verify(&v.PubKey87, digest, signature, nil)
	default:
		err = errors.New("unsupported MLDSA mode")
	}
	if err != nil {
		return false, err
	}
	mldsaLogger.Infof("** MLDSA Signer verified in %s, result %t", time.Since(start), valid)
	return valid, nil
}

func (s *MldsaSigner) GetSimulatedHybridCert() ([]byte, error) {
	if s.ZeroData {
		return []byte{}, nil
	}
	if s.Mode == 44 {
		return mldsa44CertPem, nil
	} else if s.Mode == 65 {
		return mldsa65CertPem, nil
	} else if s.Mode == 87 {
		return mldsa87CertPem, nil
	}
	return nil, errors.New("unsupported MLDSA mode")
}
