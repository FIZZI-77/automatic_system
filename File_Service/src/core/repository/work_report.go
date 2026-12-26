package repository

import (
	"context"
	"fmt"

	"file/models"

	"github.com/google/uuid"
)

// LinkWorkReport закрепляет PDF и исходники одной транзакцией. Повтор для
// того же акта допустим; чужие, незагруженные и уже удалённые файлы запрещены.
func (r *Repository) LinkWorkReport(ctx context.Context, report, document, actor uuid.UUID, files []uuid.UUID, privileged bool) (*models.File, error) {
	tx, err := r.writeDB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Одинаковый порядок блокировок для параллельных групп с общими файлами.
	locked, err := tx.Exec(ctx, `SELECT id FROM files WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, files)
	if err != nil {
		return nil, fmt.Errorf("lock work report files: %w", err)
	}

	if locked.RowsAffected() != int64(len(files)) {
		return nil, models.ErrReportBundleConflict
	}

	updated, err := tx.Exec(ctx, `
		UPDATE files
		SET resource_type='work_report', resource_id=$2, status='LINKED', updated_at=now()
		WHERE id=ANY($1::uuid[]) AND ($5 OR owner_user_id=$3)
		  AND (id<>$4 OR content_type='application/pdf')
		  AND ((status='UPLOADED' AND resource_id IS NULL)
		       OR (status='LINKED' AND resource_type='work_report' AND resource_id=$2))`,
		files, report, actor, document, privileged)
	if err != nil {
		return nil, fmt.Errorf("link work report files: %w", err)
	}

	if updated.RowsAffected() != int64(len(files)) {
		return nil, models.ErrReportBundleConflict
	}

	file, err := scan(tx.QueryRow(ctx, `SELECT id,owner_user_id,resource_type,resource_id,name,content_type,size,checksum,
		object_key,status,created_at,updated_at FROM files WHERE id=$1`, document))
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return file, nil
}
