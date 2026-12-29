package card

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"go.mozilla.org/pkcs7"
)

// MedicalCrypto contains independent checks of the original chip data.
// RFZO online updates are outside the scope of the card signatures.
type MedicalCrypto struct {
	Holder  *x509.Certificate
	Signers [3]*x509.Certificate
	Matches [4]bool
}

// ReadCrypto reads the signed records before switching to the PKCS#15
// application. Missing records must not prevent viewing other certificates.
func (card *MedicalCard) ReadCrypto() (MedicalCrypto, error) {
	var result MedicalCrypto
	if err := card.InitCard(); err != nil {
		return result, err
	}

	files := [][]byte{card.medicalDocumentFile, card.fixedPersonalFile, card.variablePersonalFile, card.variableAdminFile}
	// 0D05 uses the two middle digest slots. 0D06 and 0D09 each have one.
	records := []struct {
		id        byte
		tag       uint16
		slots     int
		firstSlot int
		fileIDs   []byte
	}{
		{5, 0x750, 4, 1, []byte{1, 2}},
		{6, 0x760, 1, 0, []byte{3}},
		{9, 0x770, 1, 0, []byte{4}},
	}
	var errs []error
	for i, r := range records {
		record, err := card.ReadFile([]byte{0x0d, r.id})
		if err != nil {
			errs = append(errs, fmt.Errorf("reading 0D%02X: %w", r.id, err))
			continue
		}
		signer, hashes, err := medicalSignature(record, r.tag)
		result.Signers[i] = signer
		if err != nil {
			errs = append(errs, fmt.Errorf("verifying 0D%02X: %w", r.id, err))
			continue
		}
		if len(hashes) != r.slots*sha256.Size {
			errs = append(errs, fmt.Errorf("invalid digest length in 0D%02X: %d", r.id, len(hashes)))
			continue
		}
		for j, id := range r.fileIDs {
			start := (r.firstSlot + j) * sha256.Size
			result.Matches[id-1] = matchesMedicalFile(id, files[id-1], hashes[start:start+sha256.Size])
			if !result.Matches[id-1] {
				errs = append(errs, fmt.Errorf("digest mismatch for 0D%02X", id))
			}
		}
	}
	holder, err := card.readHolderCertificate()
	if err != nil {
		errs = append(errs, fmt.Errorf("reading holder certificate: %w", err))
	}
	result.Holder = holder
	return result, errors.Join(errs...)
}

func medicalSignature(record []byte, tag uint16) (*x509.Certificate, []byte, error) {
	if len(record) < 4 {
		return nil, nil, io.ErrUnexpectedEOF
	}
	if binary.LittleEndian.Uint16(record) != tag {
		return nil, nil, errors.New("unexpected signature tag")
	}
	if int(binary.LittleEndian.Uint16(record[2:])) != len(record)-4 {
		return nil, nil, errors.New("invalid signature length")
	}
	signed, err := pkcs7.Parse(record[4:])
	if err != nil {
		return nil, nil, fmt.Errorf("parsing PKCS#7: %w", err)
	}
	signer := signed.GetOnlySigner()
	if signer == nil {
		return nil, nil, errors.New("expected one signer")
	}
	if err := signed.Verify(); err != nil {
		return signer, nil, err
	}
	return signer, signed.Content, nil
}

func matchesMedicalFile(id byte, data, digest []byte) bool {
	if len(data) == 0 || len(data) > 65535 {
		return false
	}
	// MedicalCard.ReadFile strips the little-endian tag and length.
	header := []byte{id, 0x0d, byte(len(data)), byte(len(data) >> 8)}
	sum := sha256.Sum256(append(header, data...))
	return bytes.Equal(sum[:], digest)
}

func (card *MedicalCard) readHolderCertificate() (*x509.Certificate, error) {
	aid := []byte{0xa0, 0, 0, 0, 0x63, 0x50, 0x4b, 0x43, 0x53, 0x2d, 0x31, 0x35}
	if err := card.selectWithGetResponse(4, aid); err != nil {
		return nil, err
	}
	if err := card.selectWithGetResponse(0, []byte{0x71, 2}); err != nil {
		return nil, err
	}
	header, err := read(card.smartCard, 0, 6)
	if err != nil {
		return nil, err
	}
	if len(header) != 6 {
		return nil, io.ErrUnexpectedEOF
	}
	size := int(binary.LittleEndian.Uint16(header)) - 4
	if size <= 0 {
		return nil, errors.New("invalid certificate size")
	}
	var compressed []byte
	for len(compressed) < size {
		count := min(32, size-len(compressed))
		chunk, err := read(card.smartCard, uint(6+len(compressed)), uint(count))
		if err != nil {
			return nil, err
		}
		if len(chunk) == 0 || len(chunk) > count {
			return nil, io.ErrUnexpectedEOF
		}
		compressed = append(compressed, chunk...)
	}
	z, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer z.Close()
	der, err := io.ReadAll(io.LimitReader(z, 65536))
	if err != nil {
		return nil, err
	}
	if len(der) == 65536 {
		return nil, errors.New("invalid compressed certificate")
	}
	return x509.ParseCertificate(der)
}
