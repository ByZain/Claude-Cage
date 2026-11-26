package vm

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/lima-vm/lima/v2/pkg/downloader"
	"github.com/lima-vm/lima/v2/pkg/limatype"
	"github.com/opencontainers/go-digest"
)

const testDebianSuffix = "trixie/release/debian-13-genericcloud-aarch64.qcow2"

func testDebianCacheImage(location string, data []byte) limatype.Image {
	return limatype.Image{
		File:    limatype.File{Location: location, Arch: "aarch64", Digest: digest.SHA512.FromBytes(data)},
		Variant: "genericcloud",
	}
}

func writeTestCacheFile(t *testing.T, root, location, name string, data []byte) string {
	t.Helper()
	dir := imageCacheDir(root, location)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func checkTestCacheFile(t *testing.T, path string, data []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("cache file %s differs from the expected bytes: %v", filepath.Base(path), err)
	}
}

func TestDebianImageCacheReusesLegacyAndAlternateURLs(t *testing.T) {
	data, partial := []byte("pinned image fixture"), []byte("an existing partial")
	official := debianCloudOfficial + testDebianSuffix
	nju := debianImageMirrors[0].base + testDebianSuffix
	ustc := debianImageMirrors[1].base + testDebianSuffix
	legacyURL := "https://original-mirror.invalid/" + testDebianSuffix

	for _, fixture := range []struct {
		name       string
		legacy     bool
		candidate  string
		digestFile bool
	}{
		{name: "legacy unrelated URL verified against its advertised pin", legacy: true, candidate: legacyURL, digestFile: true},
		{name: "current alternate mirror with no metadata", candidate: ustc},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			active, legacy := t.TempDir(), t.TempDir()
			source := active
			if fixture.legacy {
				source = legacy
			}
			target := testDebianCacheImage(official, data)
			part := testDebianCacheImage(nju, data)
			original := writeTestCacheFile(t, source, fixture.candidate, "data", data)
			if fixture.digestFile {
				writeTestCacheFile(t, source, fixture.candidate, imageDigestFile, []byte(target.Digest))
			}
			partPath := writeTestCacheFile(t, active, nju, "data.part", partial)
			images, err := reuseDebianImageCache(t.Context(), []limatype.Image{part, target}, target.Arch, active, legacy)
			if err != nil || len(images) != 2 || images[0].Location != official || images[1].Location != nju {
				t.Fatalf("expected verified cache before the partial: %+v, %v", images, err)
			}
			checkTestCacheFile(t, original, data)
			checkTestCacheFile(t, partPath, partial)
			checkTestCacheFile(t, filepath.Join(imageCacheDir(active, official), "data"), data)
			checkTestCacheFile(t, filepath.Join(imageCacheDir(active, official), imageDigestFile), []byte(target.Digest))
		})
	}
}

func TestDebianImageCacheQuarantinesBadCompletedDataAndKeepsPartialPriority(t *testing.T) {
	active, legacy := t.TempDir(), t.TempDir()
	data, bad := []byte("verified image fixture"), []byte("not the pinned image")
	var images []limatype.Image
	for _, mirror := range debianImageMirrors {
		image := testDebianCacheImage(mirror.base+testDebianSuffix, data)
		images = append(images, image)
		writeTestCacheFile(t, active, image.Location, "data", bad)
		writeTestCacheFile(t, active, image.Location, imageDigestFile, []byte(image.Digest))
	}
	converted := filepath.Join(imageCacheDir(active, images[0].Location), "imgconv")
	if err := os.Mkdir(converted, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(converted, "raw"), bad, 0600); err != nil {
		t.Fatal(err)
	}
	legacyWrong := writeTestCacheFile(t, legacy, images[2].Location, "data", bad)
	writeTestCacheFile(t, legacy, images[2].Location, imageDigestFile, []byte(images[2].Digest))
	partial := writeTestCacheFile(t, active, images[1].Location, "data.part", data[:5])
	ordered, err := reuseDebianImageCache(t.Context(), images, images[0].Arch, active, legacy)
	if err != nil || len(ordered) != 3 || ordered[0].Location != images[1].Location || ordered[1].Location != images[0].Location {
		t.Fatalf("expected partial then fresh URL: %+v, %v", ordered, err)
	}
	for _, image := range images {
		dir := imageCacheDir(active, image.Location)
		quarantined, err := filepath.Glob(filepath.Join(dir, ".cage-unverified-image-*", "data"))
		if err != nil || len(quarantined) != 1 {
			t.Fatalf("unverified data did not go to quarantine: %v, %v", quarantined, err)
		}
		checkTestCacheFile(t, quarantined[0], bad)
		if image.Location == images[0].Location {
			checkTestCacheFile(t, filepath.Join(filepath.Dir(quarantined[0]), "imgconv", "raw"), bad)
		}
		if _, err := os.Stat(filepath.Join(dir, "data")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unverified data was published again: %v", err)
		}
	}
	checkTestCacheFile(t, legacyWrong, bad)
	checkTestCacheFile(t, partial, data[:5])
	if _, err := os.Stat(converted); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old converted cache is still active: %v", err)
	}
}

func TestDebianImageCacheLeavesUnreadableEntriesInPlace(t *testing.T) {
	active := t.TempDir()
	data := []byte("verified image fixture")
	first := testDebianCacheImage(debianImageMirrors[0].base+testDebianSuffix, data)
	second := testDebianCacheImage(debianImageMirrors[1].base+testDebianSuffix, data)
	wrongType := filepath.Join(imageCacheDir(active, first.Location), "data")
	if err := os.MkdirAll(wrongType, 0700); err != nil {
		t.Fatal(err)
	}
	ordered, err := reuseDebianImageCache(t.Context(), []limatype.Image{first, second}, first.Arch, active, "")
	if err != nil || len(ordered) != 1 || ordered[0].Location != second.Location {
		t.Fatalf("expected next URL after unreadable cache: %+v, %v", ordered, err)
	}
	if info, err := os.Stat(wrongType); err != nil || !info.IsDir() {
		t.Fatalf("unreadable data path was moved: %v", err)
	}
}

type imageCacheOfflineTransport struct{}

func (imageCacheOfflineTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("image must be reused without HTTP")
}

func TestDebianImageCachePreservesLimaRawConversion(t *testing.T) {
	tool, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Skip("qemu-img is unavailable")
	}
	qcow := filepath.Join(t.TempDir(), "source.qcow2")
	if out, err := exec.CommandContext(t.Context(), tool, "create", "-f", "qcow2", qcow, "64K").CombinedOutput(); err != nil {
		t.Fatalf("create QCOW2 fixture: %v: %s", err, out)
	}
	data, err := os.ReadFile(qcow)
	if err != nil {
		t.Fatal(err)
	}
	active, legacy := t.TempDir(), t.TempDir()
	image := testDebianCacheImage(debianCloudOfficial+testDebianSuffix, data)
	legacyPath := writeTestCacheFile(t, legacy, debianImageMirrors[1].base+testDebianSuffix, "data", data)
	ordered, err := reuseDebianImageCache(t.Context(), []limatype.Image{image}, image.Arch, active, legacy)
	if err != nil || len(ordered) != 1 {
		t.Fatalf("reusing legacy cache: %+v, %v", ordered, err)
	}
	client := http.DefaultClient
	http.DefaultClient = &http.Client{Transport: imageCacheOfflineTransport{}}
	t.Cleanup(func() { http.DefaultClient = client })
	output := filepath.Join(t.TempDir(), "image")
	result, err := downloader.Download(t.Context(), output, ordered[0].Location,
		downloader.WithCacheDir(active), downloader.WithExpectedDigest(image.Digest), downloader.WithImageFormats([]string{"raw"}))
	if err != nil {
		t.Fatal(err)
	}
	rawPath := filepath.Join(imageCacheDir(active, image.Location), "imgconv", "raw")
	if result.Status != downloader.StatusUsedCache || result.CachePath != rawPath {
		t.Fatalf("Lima did not reuse the seeded archive through its raw conversion: %+v", result)
	}
	checkTestCacheFile(t, legacyPath, data)
	checkTestCacheFile(t, output, make([]byte, 64<<10))
}
