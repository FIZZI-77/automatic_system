package generator

import (
	"bytes"
	_ "embed"
	"encoding/csv"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"strings"

	"report/models"

	"github.com/jung-kurt/gofpdf"
	"github.com/xuri/excelize/v2"
	_ "golang.org/x/image/webp" // Регистрирует декодер WebP для image.Decode.
)

type Generator struct {
}

//go:embed fonts/DejaVuSans.ttf
var regularFont []byte

//go:embed fonts/DejaVuSans-Bold.ttf
var boldFont []byte

func New() *Generator {
	return &Generator{}
}

func (g *Generator) Generate(format models.Format, name string, rows [][]string) (models.Artifact, error) {
	switch format {
	case models.FormatCSV:
		return csvFile(name, rows)
	case models.FormatXLSX:
		return xlsxFile(name, rows)
	case models.FormatPDF:
		return pdfFile(name, rows)
	default:
		return models.Artifact{}, fmt.Errorf("unsupported format %s", format)
	}
}

func safe(v string) string {
	v = strings.TrimSpace(v)

	if v == "" {
		return "report"
	}

	return strings.Map(func(r rune) rune {

		if r == '/' || r == '\\' || r == ':' {
			return '-'
		}

		return r
	}, v)
}

func csvFile(name string, rows [][]string) (models.Artifact, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	e := w.WriteAll(rows)

	if e == nil {
		e = w.Error()
	}

	return models.Artifact{
		Name:        safe(name) + ".csv",
		ContentType: "text/csv",
		Data:        b.Bytes(),
	}, e
}

func xlsxFile(name string, rows [][]string) (models.Artifact, error) {
	f := excelize.NewFile()
	defer func() { _ = f.Close() }()
	for i, row := range rows {
		for j, v := range row {
			cell, _ := excelize.CoordinatesToCellName(j+1, i+1)
			_ = f.SetCellValue("Sheet1", cell, v)
		}
	}
	b, e := f.WriteToBuffer()

	if e != nil {
		return models.Artifact{}, e
	}

	return models.Artifact{
		Name:        safe(name) + ".xlsx",
		ContentType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		Data:        b.Bytes(),
	}, nil
}

func pdfFile(name string, rows [][]string) (models.Artifact, error) {
	p := gofpdf.New("L", "mm", "A4", "")
	p.AddPage()
	p.SetFont("Arial", "B", 14)
	p.Cell(0, 10, name)
	p.Ln(12)
	p.SetFont("Arial", "", 8)
	for _, row := range rows {
		width := 270.0 / float64(max(1, len(row)))
		for _, v := range row {
			p.CellFormat(width, 7, v, "1", 0, "L", false, 0, "")
		}
		p.Ln(7)
	}
	var b bytes.Buffer
	e := p.Output(&b)

	return models.Artifact{
		Name:        safe(name) + ".pdf",
		ContentType: "application/pdf",
		Data:        b.Bytes(),
	}, e
}

// GenerateCompletion создаёт краткий акт выполненных работ для Ticket Service.
// Документ содержит только необходимые бизнес-процессу поля и размещает
// поддерживаемые фотографии на следующих страницах.
func (g *Generator) GenerateCompletion(v models.CompletionReport, images []models.EmbeddedImage) (models.Artifact, error) {
	return g.generateCompletion(v, images, 24_000_000, models.MaxCompletionPDFBytes)
}

func (g *Generator) generateCompletion(v models.CompletionReport, images []models.EmbeddedImage, maxPixels, maxPDF int) (models.Artifact, error) {
	headers, err := planPhotos(images, maxPixels)
	if err != nil {
		return models.Artifact{}, err
	}

	p := gofpdf.New("P", "mm", "A4", "")

	p.AddUTF8FontFromBytes("Report", "", regularFont)
	p.AddUTF8FontFromBytes("Report", "B", boldFont)

	if p.Error() != nil {
		return models.Artifact{}, fmt.Errorf(
			"register completion report fonts: %w",
			p.Error(),
		)
	}

	p.SetMargins(20, 18, 20)
	p.SetAutoPageBreak(true, 18)
	p.AddPage()
	p.SetTextColor(31, 72, 60)
	p.SetFont("Report", "B", 18)
	p.MultiCell(0, 9, "Отчёт о выполнении заявки", "", "L", false)
	p.SetFont("Report", "", 9)
	p.SetTextColor(91, 110, 104)
	p.Cell(0, 7, "Заявка "+v.Ticket.ID)
	p.Ln(12)

	field := func(label, value string) {
		p.SetFont("Report", "B", 9)
		p.SetTextColor(91, 110, 104)
		p.Cell(54, 7, label)
		p.SetFont("Report", "", 10)
		p.SetTextColor(28, 43, 39)
		p.MultiCell(0, 7, fallback(value, "Не указано"), "", "L", false)
		p.Ln(1)
	}
	field("Заявка", v.Ticket.Title)
	field("Адрес", v.Ticket.Address)
	field("Заявку открыл", v.OpenedBy)
	field("Бригада", fallback(v.Brigade.Name, v.Brigade.ID))
	members := make([]string, 0, len(v.Brigade.Members))
	for _, member := range v.Brigade.Members {
		name := fallback(member.FullName, member.UserID)

		if strings.TrimSpace(member.Role) != "" {
			name += " (" + member.Role + ")"
		}

		members = append(members, name)
	}
	// Снимок получен при оформлении акта; это не подтверждение участников выезда.
	field("Состав на дату оформления", strings.Join(members, ", "))
	p.Ln(5)
	p.SetFillColor(239, 246, 242)
	p.SetTextColor(31, 72, 60)
	p.SetFont("Report", "B", 11)
	p.CellFormat(0, 9, "Описание выполненных работ", "", 1, "L", true, 0, "")
	p.SetFont("Report", "", 10)
	p.SetTextColor(28, 43, 39)
	p.SetFillColor(250, 252, 250)
	p.MultiCell(0, 7, fallback(v.Description, "Описание не указано"), "", "L", true)

	remaining := maxPDF

	for index, item := range images {
		photo, err := preparePhoto(item, headers[index], remaining)
		if err != nil {
			return models.Artifact{}, fmt.Errorf("фотоматериал %q: %w", item.Name, err)
		}

		remaining -= len(photo.data)
		p.AddPage()
		p.SetFont("Report", "B", 11)
		p.SetTextColor(31, 72, 60)
		p.Cell(0, 8, fmt.Sprintf("Фотоматериал %d: %s", index+1, fallback(item.Name, "фото")))
		p.Ln(12)
		options := gofpdf.ImageOptions{
			ImageType: photo.kind,
			ReadDpi:   true,
		}
		name := fmt.Sprintf("completion-image-%d", index)
		p.RegisterImageOptionsReader(name, options, bytes.NewReader(photo.data))
		if err := p.Error(); err != nil {
			return models.Artifact{}, fmt.Errorf("встроить фотоматериал %q: %w", item.Name, err)
		}

		maxW, maxH := 170.0, 235.0
		ratio := float64(photo.width) / float64(photo.height)
		w, h := maxW, maxW/ratio

		if h > maxH {
			h, w = maxH, maxH*ratio
		}

		p.ImageOptions(name, 20+(170-w)/2, p.GetY(), w, h, false, options, 0, "")
	}

	out := limitedBuffer{limit: maxPDF}

	if err := p.Output(&out); err != nil {
		return models.Artifact{}, err
	}

	return models.Artifact{
		Name:        "ticket-" + safe(v.Ticket.ID) + "-completion.pdf",
		ContentType: "application/pdf",
		Data:        out.data.Bytes(),
	}, nil
}

func fallback(values ...string) string {
	for _, value := range values {

		if value = strings.TrimSpace(value); value != "" {
			return value
		}

	}
	return ""
}

// pdfPhoto содержит ограниченное по размеру изображение в формате, который принимает PDF.
type pdfPhoto struct {
	kind          string
	width, height int
	data          []byte
}

type photoHeader struct {
	width, height int
	format        string
}

// planPhotos проверяет заголовки всего набора до распаковки первого снимка.
// Ограничение стороны также ограничивает размер строковых буферов кодека.
func planPhotos(images []models.EmbeddedImage, maxPixels int) ([]photoHeader, error) {
	const maxSide = 12_000

	if len(images) > models.MaxCompletionAttachments {
		return nil, fmt.Errorf("%w: не более %d фотоматериалов", models.ErrCompletionBudget, models.MaxCompletionAttachments)
	}

	headers := make([]photoHeader, 0, len(images))
	remainingBytes := models.MaxCompletionPhotoBytes
	remainingPixels := maxPixels

	for _, item := range images {
		if len(item.Data) > remainingBytes {
			return nil, fmt.Errorf("%w: суммарный размер фотоматериалов более %d байт", models.ErrCompletionBudget, models.MaxCompletionPhotoBytes)
		}

		remainingBytes -= len(item.Data)
		config, format, err := image.DecodeConfig(bytes.NewReader(item.Data))
		if err != nil {
			return nil, fmt.Errorf("прочитать заголовок фотоматериала %q: %w", item.Name, err)
		}

		if config.Width <= 0 || config.Height <= 0 || config.Width > maxSide || config.Height > maxSide {
			return nil, fmt.Errorf("%w: каждая сторона фото должна быть от 1 до %d пикселей", models.ErrCompletionBudget, maxSide)
		}

		if config.Width > remainingPixels/config.Height {
			return nil, fmt.Errorf("%w: суммарное разрешение фотоматериалов более %d пикселей", models.ErrCompletionBudget, maxPixels)
		}

		switch format {
		case "jpeg", "gif", "png", "webp":
		default:
			return nil, fmt.Errorf("формат %s не поддерживается", format)
		}

		remainingPixels -= config.Width * config.Height
		headers = append(headers, photoHeader{width: config.Width, height: config.Height, format: format})
	}

	return headers, nil
}

// limitedBuffer не принимает частичный объект: при превышении лимита акт не выпускается.
type limitedBuffer struct {
	data  bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.data.Len() {
		return 0, fmt.Errorf("%w: недостаточно места для изображения или готового PDF (лимит %d байт)", models.ErrCompletionBudget, b.limit)
	}

	return b.data.Write(p)
}

// preparePhoto проверяет полные пиксельные данные. В PDF попадает исходный JPEG
// или заново закодированный непрозрачный PNG на белом фоне страницы. Исходные вложения не изменяются.
func preparePhoto(item models.EmbeddedImage, header photoHeader, remaining int) (pdfPhoto, error) {
	if header.format == "jpeg" && len(item.Data) > remaining {
		return pdfPhoto{}, fmt.Errorf("%w: суммарный размер изображений в PDF превышен", models.ErrCompletionBudget)
	}

	decoded, _, err := image.Decode(bytes.NewReader(item.Data))
	if err != nil {
		return pdfPhoto{}, fmt.Errorf("прочитать изображение: %w", err)
	}

	photo := pdfPhoto{width: header.width, height: header.height, data: item.Data, kind: "JPG"}
	if header.format == "jpeg" {
		return photo, nil
	}

	bounds := decoded.Bounds()
	canvas := image.NewRGBA(bounds)
	draw.Draw(canvas, bounds, image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.Draw(canvas, bounds, decoded, bounds.Min, draw.Over)

	buf := limitedBuffer{limit: remaining}
	if err := png.Encode(&buf, canvas); err != nil {
		return pdfPhoto{}, fmt.Errorf("преобразовать изображение в PNG: %w", err)
	}

	photo.kind = "PNG"
	photo.data = buf.data.Bytes()
	return photo, nil
}
