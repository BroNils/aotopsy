package analysis

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
)

const (
	// Hard anti-DoS caps for untrusted Flutter container metadata files.
	maxNoticesCompressedBytes = 8 << 20  // 8 MiB compressed NOTICES.Z
	maxNoticesExpandedBytes   = 32 << 20 // 32 MiB expanded NOTICES text
	maxAssetManifestBytes     = 16 << 20 // 16 MiB AssetManifest.bin / .json
	maxStandardCodecDepth     = 16
	maxStandardCodecItems     = 100000
	maxStandardCodecNodes     = 500000
	maxFlutterDependencies    = 50000
)

// FlutterDependency is one package entry extracted from Flutter's NOTICES.Z / NOTICES.
type FlutterDependency struct {
	Name string `json:"name"`
}

// DecodeFlutterNoticesZ inflates a Flutter flutter_assets/NOTICES.Z zlib stream
// under a hard expansion cap using O(1) streaming memory and extracts sorted
// unique dependency/package names.
func DecodeFlutterNoticesZ(compressed []byte) ([]FlutterDependency, error) {
	if len(compressed) == 0 {
		return nil, nil
	}
	if len(compressed) > maxNoticesCompressedBytes {
		return nil, metadataLimitf("NOTICES.Z compressed size %d exceeds limit %d", len(compressed), maxNoticesCompressedBytes)
	}
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("NOTICES.Z zlib header: %w", err)
	}
	defer func() { _ = zr.Close() }()

	deps, err := decodeFlutterNoticesStream(zr, maxNoticesExpandedBytes)
	if err != nil {
		return nil, fmt.Errorf("NOTICES.Z inflate: %w", err)
	}
	return deps, nil
}

// DecodeFlutterNoticesText parses Flutter's plain-text NOTICES license bundle
// (sections separated by a line of 80 hyphens, each starting with one or more
// package-name lines before the first blank line).
func DecodeFlutterNoticesText(text []byte) ([]FlutterDependency, error) {
	if len(text) == 0 {
		return nil, nil
	}
	return decodeFlutterNoticesStream(bytes.NewReader(text), int64(len(text)))
}

// metadataLimitf wraps ErrMetadataLimitExceeded so callers classify a cap hit
// with errors.Is instead of matching message text.
func metadataLimitf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMetadataLimitExceeded, fmt.Sprintf(format, args...))
}

func decodeFlutterNoticesStream(r io.Reader, maxBytes int64) ([]FlutterDependency, error) {
	const sep = "--------------------------------------------------------------------------------"
	br := bufio.NewReaderSize(io.LimitReader(r, maxBytes+1), 32*1024)
	seen := make(map[string]struct{})
	var totalBytes int64

	// State machine per section:
	//   stateHeaderLead -> skipping leading blank lines of a section
	//   stateHeaderNames -> reading package name lines until first blank line
	//   stateBody -> skipping license text until next 80-hyphen separator
	const (
		stateHeaderLead = iota
		stateHeaderNames
		stateBody
	)
	state := stateHeaderLead
	for {
		line, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			// Very long line (>32 KiB) — cannot be a package header or separator;
			// count its bytes and drain until newline.
			totalBytes += int64(len(line))
			if totalBytes > maxBytes {
				return nil, metadataLimitf("expanded size exceeds limit %d bytes", maxBytes)
			}
			for err == bufio.ErrBufferFull {
				line, err = br.ReadSlice('\n')
				totalBytes += int64(len(line))
				if totalBytes > maxBytes {
					return nil, metadataLimitf("expanded size exceeds limit %d bytes", maxBytes)
				}
			}
			state = stateBody
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			continue
		}
		if err != nil && err != io.EOF {
			return nil, err
		}
		totalBytes += int64(len(line))
		if totalBytes > maxBytes {
			return nil, metadataLimitf("expanded size exceeds limit %d bytes", maxBytes)
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed == sep {
			state = stateHeaderLead
		} else {
			switch state {
			case stateHeaderLead:
				if trimmed != "" {
					if len(trimmed) > 120 || strings.ContainsAny(trimmed, "\t;") {
						state = stateBody
					} else {
						if _, exists := seen[trimmed]; !exists {
							if len(seen) >= maxFlutterDependencies {
								return nil, metadataLimitf("dependency count exceeds limit %d", maxFlutterDependencies)
							}
							seen[trimmed] = struct{}{}
						}
						state = stateHeaderNames
					}
				}
			case stateHeaderNames:
				if trimmed == "" || len(trimmed) > 120 || strings.ContainsAny(trimmed, "\t;") {
					state = stateBody
				} else {
					if _, exists := seen[trimmed]; !exists {
						if len(seen) >= maxFlutterDependencies {
							return nil, metadataLimitf("dependency count exceeds limit %d", maxFlutterDependencies)
						}
						seen[trimmed] = struct{}{}
					}
				}
			}
		}
		if err == io.EOF {
			break
		}
	}
	if len(seen) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]FlutterDependency, len(names))
	for i, name := range names {
		out[i] = FlutterDependency{Name: name}
	}
	return out, nil
}

// DecodeAssetManifestBin decodes a Flutter AssetManifest.bin encoded with
// Flutter's StandardMessageCodec (packages/flutter/lib/src/services/message_codecs.dart)
// and returns sorted unique asset paths.
func DecodeAssetManifestBin(data []byte) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) > maxAssetManifestBytes {
		return nil, fmt.Errorf("AssetManifest.bin size %d exceeds limit %d", len(data), maxAssetManifestBytes)
	}
	dec := &standardMessageDecoder{buf: data}
	root, err := dec.readValue(0)
	if err != nil {
		return nil, fmt.Errorf("AssetManifest.bin decode: %w", err)
	}
	rootMap, ok := root.(map[any]any)
	if !ok {
		return nil, fmt.Errorf("AssetManifest.bin root value is %T, want map", root)
	}
	seen := make(map[string]struct{}, len(rootMap))
	for k, v := range rootMap {
		if ks, ok := k.(string); ok && ks != "" {
			seen[ks] = struct{}{}
		}
		if variants, ok := v.([]any); ok {
			for _, item := range variants {
				switch iv := item.(type) {
				case string:
					if iv != "" {
						seen[iv] = struct{}{}
					}
				case map[any]any:
					if assetVal, ok := iv["asset"]; ok {
						if as, ok := assetVal.(string); ok && as != "" {
							seen[as] = struct{}{}
						}
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for path := range seen {
		out = append(out, path)
	}
	sort.Strings(out)
	return out, nil
}

// DecodeAssetManifestJSON decodes a legacy Flutter AssetManifest.json
// (`{"logical/path": ["variant/path", ...]}`) and returns sorted unique paths.
func DecodeAssetManifestJSON(data []byte) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) > maxAssetManifestBytes {
		return nil, fmt.Errorf("AssetManifest.json size %d exceeds limit %d", len(data), maxAssetManifestBytes)
	}
	var raw map[string][]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("AssetManifest.json decode: %w", err)
	}
	seen := make(map[string]struct{}, len(raw))
	for k, vals := range raw {
		if k != "" {
			seen[k] = struct{}{}
		}
		for _, v := range vals {
			if v != "" {
				seen[v] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for path := range seen {
		out = append(out, path)
	}
	sort.Strings(out)
	return out, nil
}

// Flutter StandardMessageCodec wire tags
// (flutter/packages/flutter/lib/src/services/message_codecs.dart).
const (
	smcNull        byte = 0
	smcTrue        byte = 1
	smcFalse       byte = 2
	smcInt32       byte = 3
	smcInt64       byte = 4
	smcLargeInt    byte = 5
	smcFloat64     byte = 6
	smcString      byte = 7
	smcUint8List   byte = 8
	smcInt32List   byte = 9
	smcInt64List   byte = 10
	smcFloat64List byte = 11
	smcList        byte = 12
	smcMap         byte = 13
	smcFloat32List byte = 14
)

type standardMessageDecoder struct {
	buf   []byte
	pos   int
	nodes int
}

func (d *standardMessageDecoder) readByte() (byte, error) {
	if d.pos >= len(d.buf) {
		return 0, io.ErrUnexpectedEOF
	}
	b := d.buf[d.pos]
	d.pos++
	return b, nil
}

func (d *standardMessageDecoder) readBytes(n int) ([]byte, error) {
	if n < 0 || n > len(d.buf)-d.pos {
		return nil, io.ErrUnexpectedEOF
	}
	s := d.buf[d.pos : d.pos+n]
	d.pos += n
	return s, nil
}

func (d *standardMessageDecoder) alignTo(alignment int) error {
	if alignment <= 1 {
		return nil
	}
	rem := d.pos % alignment
	if rem == 0 {
		return nil
	}
	pad := alignment - rem
	if pad > len(d.buf)-d.pos {
		return io.ErrUnexpectedEOF
	}
	d.pos += pad
	return nil
}

func (d *standardMessageDecoder) readSize() (int, error) {
	b, err := d.readByte()
	if err != nil {
		return 0, err
	}
	if b < 254 {
		return int(b), nil
	}
	if b == 254 {
		raw, err := d.readBytes(2)
		if err != nil {
			return 0, err
		}
		return int(binary.LittleEndian.Uint16(raw)), nil
	}
	raw, err := d.readBytes(4)
	if err != nil {
		return 0, err
	}
	v := binary.LittleEndian.Uint32(raw)
	if v > maxAssetManifestBytes {
		return 0, fmt.Errorf("size %d exceeds limit", v)
	}
	return int(v), nil
}

func (d *standardMessageDecoder) readValue(depth int) (any, error) {
	if depth > maxStandardCodecDepth {
		return nil, fmt.Errorf("nesting depth exceeds %d", maxStandardCodecDepth)
	}
	d.nodes++
	if d.nodes > maxStandardCodecNodes {
		return nil, fmt.Errorf("decoded node count exceeds %d", maxStandardCodecNodes)
	}
	tag, err := d.readByte()
	if err != nil {
		return nil, err
	}
	switch tag {
	case smcNull:
		return nil, nil
	case smcTrue:
		return true, nil
	case smcFalse:
		return false, nil
	case smcInt32:
		raw, err := d.readBytes(4)
		if err != nil {
			return nil, err
		}
		return int32(binary.LittleEndian.Uint32(raw)), nil
	case smcInt64:
		raw, err := d.readBytes(8)
		if err != nil {
			return nil, err
		}
		return int64(binary.LittleEndian.Uint64(raw)), nil
	case smcLargeInt:
		n, err := d.readSize()
		if err != nil {
			return nil, err
		}
		raw, err := d.readBytes(n)
		if err != nil {
			return nil, err
		}
		return string(raw), nil
	case smcFloat64:
		if err := d.alignTo(8); err != nil {
			return nil, err
		}
		raw, err := d.readBytes(8)
		if err != nil {
			return nil, err
		}
		return math.Float64frombits(binary.LittleEndian.Uint64(raw)), nil
	case smcString:
		n, err := d.readSize()
		if err != nil {
			return nil, err
		}
		raw, err := d.readBytes(n)
		if err != nil {
			return nil, err
		}
		return string(raw), nil
	case smcUint8List:
		n, err := d.readSize()
		if err != nil {
			return nil, err
		}
		raw, err := d.readBytes(n)
		if err != nil {
			return nil, err
		}
		out := make([]byte, n)
		copy(out, raw)
		return out, nil
	case smcInt32List:
		n, err := d.readSize()
		if err != nil {
			return nil, err
		}
		if n > maxStandardCodecItems {
			return nil, fmt.Errorf("int32 list length %d exceeds limit", n)
		}
		if err := d.alignTo(4); err != nil {
			return nil, err
		}
		if _, err := d.readBytes(n * 4); err != nil {
			return nil, err
		}
		return nil, nil
	case smcInt64List:
		n, err := d.readSize()
		if err != nil {
			return nil, err
		}
		if n > maxStandardCodecItems {
			return nil, fmt.Errorf("int64 list length %d exceeds limit", n)
		}
		if err := d.alignTo(8); err != nil {
			return nil, err
		}
		if _, err := d.readBytes(n * 8); err != nil {
			return nil, err
		}
		return nil, nil
	case smcFloat64List:
		n, err := d.readSize()
		if err != nil {
			return nil, err
		}
		if n > maxStandardCodecItems {
			return nil, fmt.Errorf("float64 list length %d exceeds limit", n)
		}
		if err := d.alignTo(8); err != nil {
			return nil, err
		}
		if _, err := d.readBytes(n * 8); err != nil {
			return nil, err
		}
		return nil, nil
	case smcFloat32List:
		n, err := d.readSize()
		if err != nil {
			return nil, err
		}
		if n > maxStandardCodecItems {
			return nil, fmt.Errorf("float32 list length %d exceeds limit", n)
		}
		if err := d.alignTo(4); err != nil {
			return nil, err
		}
		if _, err := d.readBytes(n * 4); err != nil {
			return nil, err
		}
		return nil, nil
	case smcList:
		n, err := d.readSize()
		if err != nil {
			return nil, err
		}
		if n > maxStandardCodecItems {
			return nil, fmt.Errorf("list length %d exceeds limit", n)
		}
		if n > len(d.buf)-d.pos {
			return nil, io.ErrUnexpectedEOF
		}
		initCap := n
		if initCap > 4096 {
			initCap = 4096
		}
		out := make([]any, 0, initCap)
		for i := 0; i < n; i++ {
			v, err := d.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case smcMap:
		n, err := d.readSize()
		if err != nil {
			return nil, err
		}
		if n > maxStandardCodecItems {
			return nil, fmt.Errorf("map length %d exceeds limit", n)
		}
		if n > (len(d.buf)-d.pos)/2 {
			return nil, io.ErrUnexpectedEOF
		}
		initCap := n
		if initCap > 4096 {
			initCap = 4096
		}
		out := make(map[any]any, initCap)
		for i := 0; i < n; i++ {
			k, err := d.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			v, err := d.readValue(depth + 1)
			if err != nil {
				return nil, err
			}
			// Guard against unhashable map keys in malformed inputs.
			switch k.(type) {
			case string, bool, int32, int64, float64, nil:
				out[k] = v
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unknown StandardMessageCodec tag %d at offset %d", tag, d.pos-1)
	}
}
