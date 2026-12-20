package repository

import (
	"asset/models"
	"context"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"strings"
	"time"
)

type AssetRepoStruct struct{ db *pgxpool.Pool }

// NewAssetRepoStruct создаёт хранилище объектов, обслуживания и рисков с пулом db.
func NewAssetRepoStruct(db *pgxpool.Pool) *AssetRepoStruct {
	return &AssetRepoStruct{db: db}
}

const cols = `id,external_id,department_id,type,name,address,district,municipality,ST_AsGeoJSON(geometry),status,model,serial_number,installation_year,service_life_years,warranty_until,owner,service_organization,contractor,inspection_interval_days,response_norm_minutes,repair_norm_minutes,criticality,risk_score,risk_level,last_repair_at,next_inspection_at,created_at,updated_at`

// scan читает объект в порядке cols и возвращает модель вместе с исходной ошибкой Scan.
// Геометрия ожидается в формате GeoJSON.
func scan(r pgx.Row) (*models.Asset, error) {
	var x models.Asset
	e := r.Scan(&x.ID, &x.ExternalID, &x.DepartmentID, &x.Type, &x.Name, &x.Address, &x.District, &x.Municipality, &x.Geometry, &x.Status, &x.Model, &x.SerialNumber, &x.InstallationYear, &x.ServiceLifeYears, &x.WarrantyUntil, &x.Owner, &x.ServiceOrganization, &x.Contractor, &x.InspectionIntervalDays, &x.ResponseNormMinutes, &x.RepairNormMinutes, &x.Criticality, &x.RiskScore, &x.RiskLevel, &x.LastRepairAt, &x.NextInspectionAt, &x.CreatedAt, &x.UpdatedAt)
	return &x, e
}

// Create транзакционно сохраняет объект с GeoJSON-геометрией в SRID 4326,
// следующим осмотром через InspectionIntervalDays и событием asset.CREATED.
func (r *AssetRepoStruct) Create(c context.Context, v models.CreateInput) (*models.Asset, error) {
	tx, e := r.db.Begin(c)

	if e != nil {
		return nil, e
	}

	defer func() { _ = tx.Rollback(c) }() // Best effort: the transaction may already be committed.
	x, e := scan(tx.QueryRow(c, `INSERT INTO assets(external_id,department_id,type,name,address,district,municipality,geometry,model,serial_number,installation_year,service_life_years,warranty_until,owner,service_organization,contractor,inspection_interval_days,response_norm_minutes,repair_norm_minutes,criticality,next_inspection_at)VALUES($1,$2,$3,$4,$5,$6,$7,ST_SetSRID(ST_GeomFromGeoJSON($8),4326),$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,now()+make_interval(days=>$17))RETURNING `+cols, v.ExternalID, v.DepartmentID, v.Type, v.Name, v.Address, v.District, v.Municipality, v.Geometry, v.Model, v.SerialNumber, v.InstallationYear, v.ServiceLifeYears, v.WarrantyUntil, v.Owner, v.ServiceOrganization, v.Contractor, v.InspectionIntervalDays, v.ResponseNormMinutes, v.RepairNormMinutes, v.Criticality))

	if e == nil {
		e = emit(c, tx, x.ID, "asset.CREATED", x)
	}

	if e == nil {
		e = tx.Commit(c)
	}

	return x, e
}

// Get читает объект по ID; отсутствие записи возвращает как pgx.ErrNoRows.
func (r *AssetRepoStruct) Get(c context.Context, id uuid.UUID) (*models.Asset, error) {
	return scan(r.db.QueryRow(c, `SELECT `+cols+` FROM assets WHERE id=$1`, id))
}

// Update заменяет ненулевые имя, адрес, геометрию, подрядчика и критичность объекта
// вместе с событием outbox в одной транзакции. Отсутствие даёт pgx.ErrNoRows.
func (r *AssetRepoStruct) Update(c context.Context, v models.UpdateInput) (*models.Asset, error) {
	tx, e := r.db.Begin(c)

	if e != nil {
		return nil, e
	}

	defer func() { _ = tx.Rollback(c) }() // Best effort: the transaction may already be committed.
	x, e := scan(tx.QueryRow(c, `UPDATE assets SET
		name=COALESCE($2,name),address=COALESCE($3,address),
		geometry=CASE WHEN $4::text IS NULL THEN geometry ELSE ST_SetSRID(ST_GeomFromGeoJSON($4),4326) END,
		contractor=COALESCE($5,contractor),criticality=COALESCE($6,criticality),
		risk_facts_revision=risk_facts_revision+CASE WHEN $6 IS NOT NULL AND $6<>criticality THEN 1 ELSE 0 END,
		updated_at=now()
		WHERE id=$1 RETURNING `+cols, v.ID, v.Name, v.Address, v.Geometry, v.Contractor, v.Criticality))

	if e == nil {
		e = emit(c, tx, v.ID, "asset.UPDATED", x)
	}

	if e == nil {
		e = tx.Commit(c)
	}

	return x, e
}

// List возвращает страницу объектов по ведомству, типу, району, статусу и уровню
// риска от новых к старым с отдельным общим счётчиком. Пагинацию не нормализует.
func (r *AssetRepoStruct) List(c context.Context, f models.Filter) ([]*models.Asset, int64, error) {
	w := []string{"true"}
	a := []any{}
	add := func(col string, v any) {
		a = append(a, v)
		w = append(w, fmt.Sprintf("%s=$%d", col, len(a)))
	}

	if f.DepartmentID != nil {
		add("department_id", *f.DepartmentID)
	}

	if f.Type != nil {
		add("type", *f.Type)
	}

	if f.District != nil {
		add("district", *f.District)
	}

	if f.Status != nil {
		add("status", *f.Status)
	}

	if f.RiskLevel != nil {
		add("risk_level", *f.RiskLevel)
	}

	q := strings.Join(w, " AND ")
	var total int64

	if e := r.db.QueryRow(c, "SELECT count(*) FROM assets WHERE "+q, a...).Scan(&total); e != nil {
		return nil, 0, e
	}

	a = append(a, f.Limit, f.Offset)
	rows, e := r.db.Query(c, "SELECT "+cols+" FROM assets WHERE "+q+fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d OFFSET $%d", len(a)-1, len(a)), a...)

	if e != nil {
		return nil, 0, e
	}

	defer rows.Close()
	var out []*models.Asset
	for rows.Next() {
		x, e := scan(rows)

		if e != nil {
			return nil, 0, e
		}

		out = append(out, x)
	}
	return out, total, rows.Err()
}

// ChangeStatus блокирует объект и транзакционно сохраняет статус, историю с автором
// и причиной и событие outbox. Допустимость перехода не проверяет;
// отсутствие объекта даёт pgx.ErrNoRows.
func (r *AssetRepoStruct) ChangeStatus(c context.Context, id uuid.UUID, s models.Status, actor uuid.UUID, reason string) (*models.Asset, error) {
	tx, e := r.db.Begin(c)

	if e != nil {
		return nil, e
	}

	defer func() { _ = tx.Rollback(c) }() // Best effort: the transaction may already be committed.
	var old models.Status
	e = tx.QueryRow(c, "SELECT status FROM assets WHERE id=$1 FOR UPDATE", id).Scan(&old)

	if e != nil {
		return nil, e
	}

	x, e := scan(tx.QueryRow(c, "UPDATE assets SET status=$2,updated_at=now() WHERE id=$1 RETURNING "+cols, id, s))

	if e == nil {
		_, e = tx.Exec(c, "INSERT INTO asset_status_history(asset_id,old_status,new_status,reason,changed_by)VALUES($1,$2,$3,$4,$5)", id, old, s, reason, actor)
	}

	if e == nil {
		e = emit(c, tx, id, "asset.STATUS_CHANGED", map[string]any{"asset_id": id, "old_status": old, "status": s})
	}

	if e == nil {
		e = tx.Commit(c)
	}

	return x, e
}

// Nearby ищет объекты в пределах radius метров от широты lat и долготы lon,
// используя PostGIS geography и сортировку по расстоянию. nil t снимает фильтр типа;
// координаты, радиус и limit проверяет вызывающий код.
func (r *AssetRepoStruct) Nearby(c context.Context, lat, lon, radius float64, t *string, limit int32) ([]*models.Asset, error) {
	rows, e := r.db.Query(c, "SELECT "+cols+` FROM assets WHERE($4::text IS NULL OR type=$4)AND ST_DWithin(geometry::geography,ST_SetSRID(ST_Point($2,$1),4326)::geography,$3)ORDER BY ST_Distance(geometry::geography,ST_SetSRID(ST_Point($2,$1),4326)::geography)LIMIT $5`, lat, lon, radius, t, limit)

	if e != nil {
		return nil, e
	}

	defer rows.Close()
	var out []*models.Asset
	for rows.Next() {
		x, e := scan(rows)

		if e != nil {
			return nil, e
		}

		out = append(out, x)
	}
	return out, rows.Err()
}

// RecordIncident сохраняет инцидент и outbox атомарно. Дефект в истории не отменяет
// более новый ремонт или статус; повторяемость определяется датой самого дефекта.
func (r *AssetRepoStruct) RecordIncident(c context.Context, v models.Incident) (*models.Incident, error) {
	return r.recordIncident(c, v, false)
}

// RecordTicketIncident добавляет связь с инцидентом один раз, сохраняя состояние
// объекта при обработке повторных или исторических событий.
func (r *AssetRepoStruct) RecordTicketIncident(ctx context.Context, incident models.Incident) error {
	_, err := r.recordIncident(ctx, incident, true)
	return err
}

func (r *AssetRepoStruct) recordIncident(ctx context.Context, incident models.Incident, projected bool) (*models.Incident, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}

	defer func() {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = tx.Rollback(rollbackCtx)
	}()

	// Сериализуем ручные записи и повторную доставку событий для объекта.
	if err = lockAsset(ctx, tx, incident.AssetID); err != nil {
		return nil, fmt.Errorf("lock asset: %w", err)
	}

	if projected {
		var exists bool
		err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM asset_incidents WHERE asset_id=$1 AND ticket_id=$2)`,
			incident.AssetID, incident.TicketID).Scan(&exists)
		if err != nil || exists {
			return nil, err
		}
	}

	at := incident.OccurredAt.UTC()
	err = tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM asset_incidents WHERE asset_id=$1 AND failure_type=$2
		AND occurred_at>$3 AND occurred_at<=$4)`,
		incident.AssetID, incident.FailureType, at.AddDate(0, 0, -90), at).Scan(&incident.Repeated)
	if err != nil {
		return nil, fmt.Errorf("check repeated incident: %w", err)
	}

	err = tx.QueryRow(ctx, `INSERT INTO asset_incidents
		(asset_id,ticket_id,failure_type,description,source,priority,repeated,occurred_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		incident.AssetID, incident.TicketID, incident.FailureType, incident.Description,
		incident.Source, incident.Priority, incident.Repeated, at).Scan(&incident.ID)
	if err != nil {
		return nil, fmt.Errorf("insert asset incident: %w", err)
	}

	// Задним числом событие меняет признак повторности более поздних дефектов.
	_, err = tx.Exec(ctx, `UPDATE asset_incidents SET repeated=true
		WHERE asset_id=$1 AND failure_type=$2 AND NOT repeated
		AND occurred_at>$3 AND occurred_at<$4`,
		incident.AssetID, incident.FailureType, at, at.AddDate(0, 0, 90))
	if err != nil {
		return nil, fmt.Errorf("update repeated incidents: %w", err)
	}

	// Импорт старого инцидента влияет на историю и риск, но не отменяет более поздний ремонт.
	_, err = tx.Exec(ctx, `UPDATE assets SET
		status=CASE WHEN NOT $2 AND status IN ('ACTIVE','DAMAGED')
			AND (last_repair_at IS NULL OR last_repair_at<$3)
			AND NOT EXISTS (SELECT 1 FROM asset_status_history WHERE asset_id=$1 AND created_at>$3)
			THEN 'DAMAGED' ELSE status END,
		risk_facts_revision=risk_facts_revision+1,updated_at=now()
		WHERE id=$1`, incident.AssetID, projected, at)
	if err != nil {
		return nil, fmt.Errorf("update incident facts: %w", err)
	}

	if err = emit(ctx, tx, incident.AssetID, "asset.INCIDENT_RECORDED", incident); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit asset incident: %w", err)
	}
	return &incident, nil
}

// CompleteRepair сохраняет ремонт в истории. Более ранний ремонт не отменяет новый
// дефект, смену статуса, списание или уже зарегистрированный более поздний ремонт.
func (r *AssetRepoStruct) CompleteRepair(ctx context.Context, repair models.Repair) (*models.Repair, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Один и тот же порядок блокировок для ремонта, осмотра и инцидента объекта.
	if err := lockAsset(ctx, tx, repair.AssetID); err != nil {
		return nil, err
	}

	err = tx.QueryRow(ctx, `INSERT INTO asset_repairs
		(asset_id,incident_id,ticket_id,brigade_id,description,replaced_components,duration_minutes,completed_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		repair.AssetID, repair.IncidentID, repair.TicketID, repair.BrigadeID,
		repair.Description, repair.ReplacedComponents, repair.DurationMinutes, repair.CompletedAt,
	).Scan(&repair.ID)
	if err != nil {
		return nil, fmt.Errorf("record repair: %w", err)
	}

	_, err = tx.Exec(ctx, `UPDATE assets SET
		status=CASE WHEN status IN ('DAMAGED','UNDER_REPAIR')
			AND (last_repair_at IS NULL OR last_repair_at<=$2)
			AND NOT EXISTS (SELECT 1 FROM asset_status_history WHERE asset_id=$1 AND created_at>$2)
			AND NOT EXISTS (SELECT 1 FROM asset_incidents WHERE asset_id=$1 AND occurred_at>$2)
			THEN 'ACTIVE' ELSE status END,
		last_repair_at=GREATEST(last_repair_at,$2),
		risk_facts_revision=risk_facts_revision+1,updated_at=now()
		WHERE id=$1`, repair.AssetID, repair.CompletedAt)
	if err != nil {
		return nil, fmt.Errorf("apply repair facts: %w", err)
	}

	if err := emit(ctx, tx, repair.AssetID, "asset.REPAIR_COMPLETED", repair); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &repair, nil
}

// lockAsset сериализует изменения паспорта до записи зависимых строк.
func lockAsset(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	var locked uuid.UUID
	return tx.QueryRow(ctx, "SELECT id FROM assets WHERE id=$1 FOR UPDATE", id).Scan(&locked)
}

// RecordInspection записывает осмотр и событие атомарно. Только явно указанный план
// того же объекта и вида может быть исполнен. Прошлая дата не откатывает расписание.
func (r *AssetRepoStruct) RecordInspection(ctx context.Context, inspection models.Inspection) (*models.Inspection, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockAsset(ctx, tx, inspection.AssetID); err != nil {
		return nil, err
	}

	if inspection.PlanID != nil {
		replayed, err := applyInspectionPlan(ctx, tx, &inspection)
		if err != nil {
			return nil, err
		}
		if replayed {
			return &inspection, nil
		}
	}

	err = tx.QueryRow(ctx, `INSERT INTO asset_inspections
		(asset_id,inspector_user_id,kind,result,defect_found,condition_score,recommendation,inspected_at,plan_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
		inspection.AssetID, inspection.InspectorID, inspection.Kind, inspection.Result,
		inspection.DefectFound, inspection.ConditionScore, inspection.Recommendation,
		inspection.InspectedAt, inspection.PlanID,
	).Scan(&inspection.ID)
	if err != nil {
		return nil, fmt.Errorf("record inspection: %w", err)
	}

	_, err = tx.Exec(ctx, `UPDATE assets SET
		next_inspection_at=GREATEST(next_inspection_at,(SELECT max(inspected_at) FROM asset_inspections WHERE asset_id=$1)
			+make_interval(days=>inspection_interval_days)),
		risk_facts_revision=risk_facts_revision+1,updated_at=now() WHERE id=$1`, inspection.AssetID)
	if err != nil {
		return nil, fmt.Errorf("update inspection facts: %w", err)
	}

	if err := emit(ctx, tx, inspection.AssetID, "asset.INSPECTION_RECORDED", inspection); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &inspection, nil
}

// applyInspectionPlan до записи осмотра сверяет план, объект и вид работ. Повтор
// той же операции не сдвигает срок второй раз; старый осмотр остаётся только в истории.
func applyInspectionPlan(ctx context.Context, tx pgx.Tx, inspection *models.Inspection) (bool, error) {
	var same bool
	err := tx.QueryRow(ctx, `SELECT id,
		(asset_id=$3 AND inspector_user_id=$4 AND kind=$5 AND result=$6 AND defect_found=$7 AND condition_score=$8 AND recommendation=$9)
		FROM asset_inspections WHERE plan_id=$1 AND inspected_at=$2`,
		inspection.PlanID, inspection.InspectedAt, inspection.AssetID, inspection.InspectorID,
		inspection.Kind, inspection.Result, inspection.DefectFound, inspection.ConditionScore, inspection.Recommendation,
	).Scan(&inspection.ID, &same)
	if err == nil {
		if !same {
			return false, fmt.Errorf("another inspection already completed this plan at this time")
		}
		return true, nil
	}
	if !IsNotFound(err) {
		return false, err
	}

	tag, err := tx.Exec(ctx, `UPDATE maintenance_plans SET
		next_due_at=CASE WHEN last_completed_at IS NULL OR last_completed_at<$3
			THEN GREATEST(next_due_at,$3::timestamptz+make_interval(days=>interval_days)) ELSE next_due_at END,
		last_completed_at=GREATEST(last_completed_at,$3)
		WHERE id=$1 AND asset_id=$2 AND kind=$4 AND active`,
		inspection.PlanID, inspection.AssetID, inspection.InspectedAt, inspection.Kind)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, fmt.Errorf("inspection must match an active plan of the same asset and kind")
	}

	return false, nil
}

// emit сохраняет событие объекта в outbox через tx со снимком v в поле data,
// новым UUID, текущим UTC-временем и снимком ведомства, типа и района объекта.
func emit(c context.Context, tx pgx.Tx, id uuid.UUID, kind string, v any) error {
	var assetType, district string
	var departmentID uuid.UUID

	if err := tx.QueryRow(c, "SELECT type,district,department_id FROM assets WHERE id=$1", id).
		Scan(&assetType, &district, &departmentID); err != nil {
		return fmt.Errorf("read asset dimensions: %w", err)
	}

	// Измерения зафиксированы при регистрации, а не восстановлены из будущего паспорта.
	raw, err := json.Marshal(map[string]any{
		"asset_type":    assetType,
		"district":      district,
		"department_id": departmentID,
		"asset_id":      id,
		"event_id":      uuid.New(),
		"event_type":    kind,
		"occurred_at":   time.Now().UTC(),
		"aggregate_id":  id,
		"data":          v,
	})
	if err != nil {
		return fmt.Errorf("encode asset event: %w", err)
	}

	_, e := tx.Exec(c, "INSERT INTO outbox_events(aggregate_id,event_type,payload)VALUES($1,$2,$3)", id, kind, raw)
	return e
}
