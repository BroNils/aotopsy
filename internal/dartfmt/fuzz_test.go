package dartfmt

import "testing"

// FuzzReadStream asserts the Dart snapshot wire-format stream decoders never
// panic or spin unboundedly on malformed byte streams.
func FuzzReadStream(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0x7f, 0x81, 0x00, 'a', 'b', 0})
	f.Fuzz(func(t *testing.T, payload []byte) {
		for _, fn := range []func(*Stream){
			func(s *Stream) { _, _ = s.ReadUnsigned() },
			func(s *Stream) { _, _ = s.ReadUnsigned64() },
			func(s *Stream) { _, _ = s.ReadTagged16() },
			func(s *Stream) { _, _ = s.ReadTagged32() },
			func(s *Stream) { _, _ = s.ReadTagged64() },
			func(s *Stream) { _, _ = s.ReadRefId() },
			func(s *Stream) { _, _ = s.ReadULEB128(64) },
			func(s *Stream) { _, _ = s.ReadSLEB128(64) },
			func(s *Stream) { _, _ = s.ReadCString() },
		} {
			s := NewStream(payload)
			fn(s)
		}
	})
}
