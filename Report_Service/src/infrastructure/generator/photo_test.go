package generator

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
	"image/jpeg"
	"image/png"
	"testing"

	"report/models"
)

// TestWebPInsideAct проверяет готовый PDF, а не только метаданные вложения.
func TestWebPInsideAct(t *testing.T) {
	// Однотонный пиксель WebP lossless.
	data, err := base64.StdEncoding.DecodeString("UklGRhoAAABXRUJQVlA4TA4AAAAvAAAAEAcQERGIiP4HAA==")
	if err != nil {
		t.Fatal(err)
	}

	input := models.CompletionReport{WorkReportID: "act"}
	photos := []models.EmbeddedImage{{Name: "photo.webp", Data: data}}
	artifact, err := New().GenerateCompletion(input, photos)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(artifact.Data, []byte("/Subtype /Image")) {
		t.Fatal("PDF does not contain the attached WebP")
	}

	photos[0].Data = []byte("not an image")
	if _, err := New().GenerateCompletion(input, photos); err == nil {
		t.Fatal("invalid image did not stop act generation")
	}
}

// TestIncompletePixelsRejected не разрешает оформить акт с одним лишь читаемым заголовком PNG.
func TestIncompletePixelsRejected(t *testing.T) {
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, image.NewGray(image.Rect(0, 0, 3, 3))); err != nil {
		t.Fatal(err)
	}

	truncated := encoded.Bytes()[:33]
	if _, _, err := image.DecodeConfig(bytes.NewReader(truncated)); err != nil {
		t.Fatalf("test needs a readable image header: %v", err)
	}

	item := models.EmbeddedImage{Name: "short.png", Data: truncated}
	headers, err := planPhotos([]models.EmbeddedImage{item}, 9)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := preparePhoto(item, headers[0], models.MaxCompletionPDFBytes); err == nil {
		t.Fatal("accepted image without pixel data")
	}
}

func TestCompletionResourceBudgets(t *testing.T) {
	t.Parallel()

	img := image.NewGray(image.Rect(0, 0, 2, 2))
	var pngPhoto, jpegPhoto bytes.Buffer

	if err := png.Encode(&pngPhoto, img); err != nil {
		t.Fatal(err)
	}

	if err := jpeg.Encode(&jpegPhoto, img, nil); err != nil {
		t.Fatal(err)
	}

	photos := []models.EmbeddedImage{
		{Name: "one.png", Data: pngPhoto.Bytes()},
		{Name: "two.jpg", Data: jpegPhoto.Bytes()},
	}

	for _, tc := range []struct {
		name          string
		pixels, bytes int
		images        []models.EmbeddedImage
		accepted      bool
	}{
		{"both fit exactly eight pixels", 8, models.MaxCompletionPDFBytes, photos, true},
		{"one pixel over combined limit", 7, models.MaxCompletionPDFBytes, photos, false},
		{"document without photos exceeds output limit", 8, 64, nil, false},
		{"no room for encoded image", 8, 8, photos, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			artifact, err := New().generateCompletion(models.CompletionReport{}, tc.images, tc.pixels, tc.bytes)
			if !tc.accepted {
				if !errors.Is(err, models.ErrCompletionBudget) || len(artifact.Data) != 0 {
					t.Fatalf("generateCompletion: got %d bytes, %v; want no artifact and budget error", len(artifact.Data), err)
				}

				return
			}

			if err != nil || !bytes.HasPrefix(artifact.Data, []byte("%PDF")) || bytes.Count(artifact.Data, []byte("/Subtype /Image")) != 2 {
				t.Fatalf("generateCompletion: got %d bytes, %v; want both images in one PDF", len(artifact.Data), err)
			}
		})
	}
}
