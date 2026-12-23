package osint

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rwcarlsen/goexif/exif"
)

type ImageInfo struct {
	Format string `json:"format"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

type GPSInfo struct {
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
	MapURL    string  `json:"map_url"`
}

type EXIFInfo struct {
	Make        string   `json:"make,omitempty"`
	Model       string   `json:"model,omitempty"`
	LensModel   string   `json:"lens_model,omitempty"`
	Software    string   `json:"software,omitempty"`
	DateTime    string   `json:"datetime,omitempty"`
	Orientation string   `json:"orientation,omitempty"`
	GPS         *GPSInfo `json:"gps,omitempty"`
}

type MetadataResult struct {
	File          string     `json:"file"`
	Size          int64      `json:"size_bytes"`
	ExtMIME       string     `json:"ext_mime_type"`
	DetectedMIME  string     `json:"detected_mime_type"`
	MIMEMismatch  bool       `json:"mime_mismatch"`
	MD5           string     `json:"md5"`
	SHA256        string     `json:"sha256"`
	Modified      string     `json:"modified"`
	Image         *ImageInfo `json:"image,omitempty"`
	EXIF          *EXIFInfo  `json:"exif,omitempty"`
	EXIFWarning   string     `json:"exif_warning,omitempty"`
	Note          string     `json:"note"`
}

func Metadata(ctx context.Context, path string) (MetadataResult, error) {
	if err := ctx.Err(); err != nil {
		return MetadataResult{}, err
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return MetadataResult{}, errors.New("caminho do arquivo vazio")
	}

	f, err := os.Open(path)
	if err != nil {
		return MetadataResult{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return MetadataResult{}, err
	}
	if st.IsDir() {
		return MetadataResult{}, errors.New("caminho aponta para diretório, não para arquivo")
	}

	// 1. Magic bytes para MIME real.
	sniffBuf := make([]byte, 512)
	nSniff, err := io.ReadFull(f, sniffBuf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return MetadataResult{}, err
	}
	detectedMIME := "application/octet-stream"
	if nSniff > 0 {
		detectedMIME = strings.Split(http.DetectContentType(sniffBuf[:nSniff]), ";")[0]
	}

	extMIME := mime.TypeByExtension(strings.ToLower(filepath.Ext(path)))
	if extMIME == "" {
		extMIME = "application/octet-stream"
	}
	extBase := strings.Split(extMIME, ";")[0]

	// 2. Hashes em stream (MD5 + SHA-256).
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return MetadataResult{}, err
	}
	hMD5 := md5.New()
	hSHA := sha256.New()
	mw := io.MultiWriter(hMD5, hSHA)

	buf := make([]byte, 64*1024)
	nBytes, err := io.CopyBuffer(mw, f, buf)
	if err != nil {
		return MetadataResult{}, err
	}

	out := MetadataResult{
		File:         filepath.Base(path),
		Size:         nBytes,
		ExtMIME:      extBase,
		DetectedMIME: detectedMIME,
		MIMEMismatch: extBase != "application/octet-stream" && extBase != detectedMIME,
		MD5:          hex.EncodeToString(hMD5.Sum(nil)),
		SHA256:       hex.EncodeToString(hSHA.Sum(nil)),
		Modified:     st.ModTime().UTC().Format(time.RFC3339),
		Note:         "Análise local: magic bytes, hashes MD5/SHA-256, dimensões e EXIF/GPS quando presentes.",
	}

	// 3. Dimensões básicas de imagem (GIF/JPEG/PNG).
	if _, err := f.Seek(0, io.SeekStart); err == nil {
		if cfg, format, err := image.DecodeConfig(io.LimitReader(f, 8<<20)); err == nil {
			out.Image = &ImageInfo{
				Format: format,
				Width:  cfg.Width,
				Height: cfg.Height,
			}
		}
	}

	// 4. EXIF + GPS.
	if _, err := f.Seek(0, io.SeekStart); err == nil {
		info, warn := extractEXIF(f)
		out.EXIF = info
		out.EXIFWarning = warn
	}

	return out, nil
}

func extractEXIF(r io.Reader) (*EXIFInfo, string) {
	x, err := exif.Decode(r)
	if err != nil {
		return nil, "sem bloco EXIF legível ou formato não suportado"
	}

	info := &EXIFInfo{}
	info.Make = readEXIFString(x, exif.Make)
	info.Model = readEXIFString(x, exif.Model)
	info.LensModel = readEXIFString(x, exif.LensModel)
	info.Software = readEXIFString(x, exif.Software)
	info.Orientation = readEXIFString(x, exif.Orientation)

	if tm, err := x.DateTime(); err == nil {
		info.DateTime = tm.UTC().Format(time.RFC3339)
	} else {
		info.DateTime = readEXIFString(x, exif.DateTimeOriginal)
	}

	if lat, lon, err := x.LatLong(); err == nil {
		info.GPS = &GPSInfo{
			Latitude:  lat,
			Longitude: lon,
			MapURL:    fmt.Sprintf("https://www.openstreetmap.org/?mlat=%.6f&mlon=%.6f#map=16/%.6f/%.6f", lat, lon, lat, lon),
		}
	}

	return info, ""
}

func readEXIFString(x *exif.Exif, field exif.FieldName) string {
	tag, err := x.Get(field)
	if err != nil {
		return ""
	}
	val, err := tag.StringVal()
	if err != nil {
		return strings.TrimSpace(tag.String())
	}
	return strings.TrimSpace(val)
}
