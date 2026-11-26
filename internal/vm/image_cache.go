package vm

import (
	"context"
	_ "crypto/sha512"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lima-vm/lima/v2/pkg/downloader"
	"github.com/lima-vm/lima/v2/pkg/limatype"
	"github.com/lima-vm/lima/v2/pkg/limatype/filenames"
	"github.com/lima-vm/lima/v2/pkg/lockutil"
	"github.com/lima-vm/lima/v2/pkg/osutil"
	"github.com/opencontainers/go-digest"
	"github.com/sylvinus/agent-vm/internal/durable"
)

const imageDigestFile = "sha512.digest"

var errImageCacheChecksum = errors.New("image cache checksum mismatch")

func prepareDebianImageCache(ctx context.Context, inst *limatype.Instance) error {
	for _, name := range []string{filenames.Image, filenames.Disk, filenames.DiffDiskLegacy} {
		if osutil.FileExists(filepath.Join(inst.Dir, name)) {
			return nil
		}
	}
	userCache, err := os.UserCacheDir()
	legacy := ""
	if err == nil {
		legacy = filepath.Join(userCache, "lima")
	}
	current := os.Getenv("CAGE_LIMA_CACHE_DIR")
	if current == "" {
		current = legacy
	}
	if !filepath.IsAbs(current) {
		return nil // Lima will report invalid cache settings itself.
	}
	inst.Config.Images, err = reuseDebianImageCache(ctx, inst.Config.Images, *inst.Config.Arch, current, legacy)
	return err
}

// Keep URLs in the runtime image list so Lima performs its usual driver-specific
// cached format conversion. A local file URL skips that conversion path.
func reuseDebianImageCache(ctx context.Context, images []limatype.Image, arch limatype.Arch, current, legacy string) ([]limatype.Image, error) {
	first := slices.IndexFunc(images, func(img limatype.Image) bool { return img.Arch == arch })
	if first == -1 {
		return images, nil
	}
	image := images[first]
	suffix := debianPinnedSuffix(image)
	if suffix == "" {
		return images, nil
	}

	// Check the real bytes of current entries before Lima can use a digest sidecar.
	var complete, partial, fresh, other []limatype.Image
	for _, img := range images {
		if img.Arch != arch || img.Digest != image.Digest || img.ArchVariant != image.ArchVariant || debianPinnedSuffix(img) != suffix {
			other = append(other, img)
			continue
		}
		dir := imageCacheDir(current, img.Location)
		if osutil.FileExists(filepath.Join(dir, "data")) {
			hit, err := inspectCurrentImageCache(ctx, dir, img.Digest)
			if err != nil {
				// An unreadable entry may still be needed. Let other URLs proceed.
				continue
			}
			if hit {
				complete = append(complete, img)
				continue
			}
		}
		if imageCachePriority(dir) == 1 {
			partial = append(partial, img)
		} else {
			fresh = append(fresh, img)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(complete) == 0 && len(partial)+len(fresh) != 0 {
		// Seed a fresh URL before any existing partial. Keep partial files intact
		// so ordinary resume still works when no verified copy can be imported.
		target := slices.Concat(fresh, partial)[0]
		if seedDebianCache(ctx, target, suffix, current, legacy) {
			complete = append(complete, target)
			if len(fresh) != 0 {
				fresh = fresh[1:]
			} else {
				partial = partial[1:]
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(complete)+len(partial)+len(fresh) == 0 {
		return nil, errors.New("no usable Debian disk image URL: existing cache entries could not be read or quarantined")
	}
	return slices.Concat(complete, partial, fresh, other), nil
}

func debianPinnedSuffix(image limatype.Image) string {
	if image.Variant != "genericcloud" || image.Digest.Validate() != nil || image.Digest.Algorithm() != digest.SHA512 {
		return ""
	}
	for _, mirror := range debianImageMirrors {
		if suffix, ok := strings.CutPrefix(image.Location, mirror.base); ok &&
			strings.HasPrefix(suffix, "trixie/") && strings.HasSuffix(suffix, ".qcow2") {
			return suffix
		}
	}
	return ""
}

func imageCacheDir(root, location string) string {
	return filepath.Join(root, "download", "by-url-sha256", downloader.CacheKey(location))
}

func seedDebianCache(ctx context.Context, target limatype.Image, suffix, current, legacy string) bool {
	dest := imageCacheDir(current, target.Location)
	sources := []string{}
	for _, root := range []string{current, legacy} {
		if root == "" {
			continue
		}
		for _, mirror := range debianImageMirrors {
			dir := imageCacheDir(root, mirror.base+suffix)
			if dir != dest && osutil.FileExists(filepath.Join(dir, "data")) {
				sources = append(sources, dir)
			}
		}
		// A different mirror URL may have cached the same pinned release.
		entries, _ := downloader.CacheEntries(downloader.WithCacheDir(root))
		for _, dir := range entries {
			if dir != dest && !slices.Contains(sources, dir) && imageDigestMatches(dir, target.Digest) {
				sources = append(sources, dir)
			}
		}
		if legacy == current {
			break
		}
	}
	if len(sources) == 0 || os.MkdirAll(dest, 0700) != nil || !isImageCacheDir(dest) {
		return false
	}
	return lockutil.WithDirLock(dest, func() error {
		if osutil.FileExists(filepath.Join(dest, "data")) {
			return verifyCurrentImageCache(ctx, dest, target.Digest)
		}
		for _, src := range sources {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := copyImageCache(ctx, src, dest, target.Location, target.Digest); err == nil {
				return nil
			} else if osutil.FileExists(filepath.Join(dest, "data")) {
				return err
			}
		}
		return errors.New("no matching Debian disk image in existing caches")
	}) == nil
}

func copyImageCache(ctx context.Context, src, dest, location string, pin digest.Digest) error {
	if err := writeImageCacheFile(dest, "data", func(data io.Writer) error {
		if err := verifyImageCache(ctx, src, data, pin); err != nil {
			return err
		}
		if err := writeImageCacheMarker(dest, "url", location); err != nil {
			return err
		}
		return writeImageCacheMarker(dest, imageDigestFile, pin.String())
	}); err != nil {
		return err
	}
	return durable.SyncDir(dest)
}

func verifyCurrentImageCache(ctx context.Context, dir string, pin digest.Digest) error {
	if err := verifyImageCache(ctx, dir, io.Discard, pin); err != nil {
		return err
	}
	if imageDigestMatches(dir, pin) {
		return nil
	}
	return writeImageCacheMarker(dir, imageDigestFile, pin.String())
}

func inspectCurrentImageCache(ctx context.Context, dir string, pin digest.Digest) (bool, error) {
	if !isImageCacheDir(dir) {
		return false, errors.New("image cache entry is not a directory")
	}
	hit := false
	err := lockutil.WithDirLock(dir, func() error {
		if !osutil.FileExists(filepath.Join(dir, "data")) {
			return nil
		}
		err := verifyCurrentImageCache(ctx, dir, pin)
		if errors.Is(err, errImageCacheChecksum) {
			return quarantineImageCache(dir)
		}
		hit = err == nil
		return err
	})
	return hit, err
}

func quarantineImageCache(dir string) error {
	quarantine, err := os.MkdirTemp(dir, ".cage-unverified-image-*")
	if err != nil {
		return err
	}
	defer os.Remove(quarantine) // Only removes the empty directory on an early error.
	// Publish the cache miss last, after old conversion and digest are hidden.
	for _, name := range []string{"imgconv", imageDigestFile, "data"} {
		if err := os.Rename(filepath.Join(dir, name), filepath.Join(quarantine, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return errors.Join(durable.SyncDir(quarantine), durable.SyncDir(dir))
}

func imageDigestMatches(dir string, pin digest.Digest) bool {
	path := filepath.Join(dir, imageDigestFile)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 256 {
		return false
	}
	data, err := os.ReadFile(path)
	return err == nil && strings.TrimSpace(string(data)) == pin.String()
}

func verifyImageCache(ctx context.Context, dir string, out io.Writer, pin digest.Digest) error {
	if !isImageCacheDir(dir) {
		return errors.New("image cache entry is not a directory")
	}
	path := filepath.Join(dir, "data")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("image cache entry has no complete regular data file")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return errors.New("image cache data changed while opening")
	}
	verifier := pin.Verifier()
	if _, err := io.Copy(io.MultiWriter(out, verifier), imageCacheReader{ctx, file}); err != nil {
		return err
	}
	if !verifier.Verified() {
		return errImageCacheChecksum
	}
	return ctx.Err()
}

func isImageCacheDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir()
}

type imageCacheReader struct {
	ctx context.Context
	r   io.Reader
}

func (r imageCacheReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func writeImageCacheMarker(dir, name, value string) error {
	return writeImageCacheFile(dir, name, func(f io.Writer) error {
		_, err := io.WriteString(f, value)
		return err
	})
}

func writeImageCacheFile(dir, name string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(dir, ".cage-image-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := write(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}
