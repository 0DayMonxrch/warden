package dockerfile

import "testing"

func FuzzParseBytes(f *testing.F) {
	f.Add([]byte("ARG V=1\nFROM alpine:$V AS b\nUSER 1000\nFROM b\nRUN <<EOF\nid\nEOF\n"))
	f.Add([]byte("# escape=`\nFROM x\nRUN a `\n b\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseBytes(data)
		if err != nil {
			return
		}
		if _, err := parsed.ToJSON(); err != nil {
			t.Error(err)
		}
		_ = parsed.ToHumanReadable()
	})
}
