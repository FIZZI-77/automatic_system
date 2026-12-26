package generator

import (
	"bytes"
	"encoding/base64"
	"image"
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

	if _, err := preparePhoto(models.EmbeddedImage{Name: "short.png", Data: truncated}); err == nil {
		t.Fatal("accepted image without pixel data")
	}
}
