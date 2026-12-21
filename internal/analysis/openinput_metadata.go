package analysis

import (
	"archive/zip"
	"fmt"
)

// Flutter's NOTICES and AssetManifest files are side metadata: the AOT binary
// has already been selected and validated when they are read, and the Flutter
// engine ignores a broken one. A problem in them is therefore recorded in
// ContainerMetadata.MetadataWarnings (naming the entry) and never discards the
// binary. The size caps stay: they bound memory, so continuing is safe.

// metadataEntry is one readable metadata file of a container, from a zip entry
// or a directory.
type metadataEntry struct {
	name string // path inside the container, used in warnings
	read func(maxBytes int64) ([]byte, error)
}

func zipMetadataEntry(f *zip.File, work *archiveWorkBudget) *metadataEntry {
	return &metadataEntry{
		name: f.Name,
		read: func(maxBytes int64) ([]byte, error) { return readZipEntryBounded(f, uint64(maxBytes), work) },
	}
}

// flutterAssetEntries holds the first entry seen for each metadata name in one
// archive or directory.
type flutterAssetEntries struct {
	noticesZ, noticesTxt, manifestBin, manifestJSON *metadataEntry
}

// claim returns the slot for a flutter_assets-relative name that is metadata
// and not yet claimed, or nil.
func (e *flutterAssetEntries) claim(rel string) **metadataEntry {
	var slot **metadataEntry
	switch rel {
	case "NOTICES.Z":
		slot = &e.noticesZ
	case "NOTICES":
		slot = &e.noticesTxt
	case "AssetManifest.bin":
		slot = &e.manifestBin
	case "AssetManifest.json":
		slot = &e.manifestJSON
	}
	if slot == nil || *slot != nil {
		return nil
	}
	return slot
}

// metadataLoader decodes at most one NOTICES and one AssetManifest across all
// the archives it is shown, preferring NOTICES.Z over NOTICES and
// AssetManifest.bin over JSON. State is tracked explicitly (not len == 0) so
// duplicate empty entries in nested APKs never trigger repeated zlib inflation.
type metadataLoader struct {
	noticesZ, noticesTxt, manifestBin, manifestJSON bool
}

// complete reports whether nothing later in the scan can replace what was
// loaded: NOTICES.Z and AssetManifest.bin are the preferred forms.
func (l *metadataLoader) complete() bool { return l.noticesZ && l.manifestBin }

func (l *metadataLoader) load(e flutterAssetEntries, meta *ContainerMetadata) {
	if !l.noticesZ {
		if e.noticesZ != nil {
			meta.applyNoticesZ(e.noticesZ)
			l.noticesZ = true
		} else if !l.noticesTxt && e.noticesTxt != nil {
			meta.applyNoticesText(e.noticesTxt)
			l.noticesTxt = true
		}
	}
	if !l.manifestBin {
		if e.manifestBin != nil {
			meta.applyAssetManifest(e.manifestBin, DecodeAssetManifestBin)
			l.manifestBin = true
		} else if !l.manifestJSON && e.manifestJSON != nil {
			meta.applyAssetManifest(e.manifestJSON, DecodeAssetManifestJSON)
			l.manifestJSON = true
		}
	}
}

func (m *ContainerMetadata) warnEntry(entry string, err error) {
	m.MetadataWarnings = append(m.MetadataWarnings, fmt.Sprintf("%s: %v", entry, err))
}

func (m *ContainerMetadata) applyNoticesZ(e *metadataEntry) {
	raw, err := e.read(maxNoticesCompressedBytes)
	if err != nil {
		m.warnEntry(e.name, err)
		return
	}
	deps, err := DecodeFlutterNoticesZ(raw)
	if err != nil {
		m.warnEntry(e.name, err)
		return
	}
	m.Dependencies = deps
}

func (m *ContainerMetadata) applyNoticesText(e *metadataEntry) {
	raw, err := e.read(maxNoticesExpandedBytes)
	if err != nil {
		m.warnEntry(e.name, err)
		return
	}
	deps, err := DecodeFlutterNoticesText(raw)
	if err != nil {
		m.warnEntry(e.name, err)
		return
	}
	m.Dependencies = deps
}

func (m *ContainerMetadata) applyAssetManifest(e *metadataEntry, decode func([]byte) ([]string, error)) {
	raw, err := e.read(maxAssetManifestBytes)
	if err != nil {
		m.warnEntry(e.name, err)
		return
	}
	assets, err := decode(raw)
	if err != nil {
		m.warnEntry(e.name, err)
		return
	}
	m.Assets = assets
}
