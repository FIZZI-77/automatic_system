package repository

import (
	"asset/models"
	"context"
	"encoding/json"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"time"
)

type CriticalRiskTicketPayload struct {
	AssetID      uuid.UUID         `json:"asset_id"`
	DepartmentID uuid.UUID         `json:"department_id"`
	Name         string            `json:"name"`
	Type         string            `json:"type"`
	Address      string            `json:"address"`
	Latitude     float64           `json:"latitude"`
	Longitude    float64           `json:"longitude"`
	Prediction   models.Prediction `json:"prediction"`
}

// CreatePlan создаёт или обновляет план для пары объект–вид обслуживания,
// активируя существующий план. Возвращает копию v с ID, Active и LastCompletedAt из базы.
func (r *AssetRepoStruct) CreatePlan(c context.Context, v models.Plan) (*models.Plan, error) {
	e := r.db.QueryRow(c, `INSERT INTO maintenance_plans(asset_id,kind,interval_days,next_due_at)VALUES($1,$2,$3,$4)ON CONFLICT(asset_id,kind)DO UPDATE SET interval_days=$3,next_due_at=$4,active=true RETURNING id,active,last_completed_at`, v.AssetID, v.Kind, v.IntervalDays, v.NextDueAt).Scan(&v.ID, &v.Active, &v.LastCompletedAt)
	return &v, e
}

// DuePlans возвращает страницу активных планов со сроком не позднее due
// по возрастанию срока и отдельный общий счётчик. nil d снимает фильтр ведомства;
// пагинацию не нормализует.
func (r *AssetRepoStruct) DuePlans(c context.Context, d *uuid.UUID, due time.Time, limit, offset int32) ([]*models.Plan, int64, error) {
	var total int64
	e := r.db.QueryRow(c, `SELECT count(*) FROM maintenance_plans p JOIN assets a ON a.id=p.asset_id WHERE p.active AND p.next_due_at<=$1 AND($2::uuid IS NULL OR a.department_id=$2)`, due, d).Scan(&total)

	if e != nil {
		return nil, 0, e
	}

	rows, e := r.db.Query(c, `SELECT p.id,p.asset_id,p.kind,p.interval_days,p.next_due_at,p.active,p.last_completed_at FROM maintenance_plans p JOIN assets a ON a.id=p.asset_id WHERE p.active AND p.next_due_at<=$1 AND($2::uuid IS NULL OR a.department_id=$2)ORDER BY p.next_due_at LIMIT $3 OFFSET $4`, due, d, limit, offset)

	if e != nil {
		return nil, 0, e
	}

	defer rows.Close()
	var out []*models.Plan
	for rows.Next() {
		var x models.Plan

		if e = rows.Scan(&x.ID, &x.AssetID, &x.Kind, &x.IntervalDays, &x.NextDueAt, &x.Active, &x.LastCompletedAt); e != nil {
			return nil, 0, e
		}

		out = append(out, &x)
	}
	return out, total, rows.Err()
}

// RiskFacts собирает характеристики объекта, инциденты после now−90 дней и now−1 год,
// повторы, приоритетные отказы и последнюю оценку осмотра. От now вычисляет полные дни
// после ремонта и просрочки осмотра; отсутствие объекта даёт pgx.ErrNoRows.
func (r *AssetRepoStruct) RiskFacts(c context.Context, id uuid.UUID, now time.Time) (RiskFacts, error) {
	var f RiskFacts
	var repair, inspection *time.Time
	from90, from365 := now.AddDate(0, 0, -90), now.AddDate(-1, 0, 0)
	const query = `SELECT
		a.risk_facts_revision, a.installation_year, a.service_life_years, a.criticality,
		a.last_repair_at, a.next_inspection_at,
		(SELECT count(*) FROM asset_incidents WHERE asset_id=a.id AND occurred_at>$2),
		(SELECT count(*) FROM asset_incidents WHERE asset_id=a.id AND occurred_at>$3),
		(SELECT count(*) FROM asset_incidents WHERE asset_id=a.id AND repeated AND occurred_at>$2),
		(SELECT count(*) FROM asset_incidents WHERE asset_id=a.id
			AND priority IN('HIGH','EMERGENCY') AND occurred_at>$2),
		(SELECT condition_score FROM asset_inspections WHERE asset_id=a.id ORDER BY inspected_at DESC LIMIT 1)
	FROM assets a WHERE a.id=$1`
	e := r.db.QueryRow(c, query, id, from90, from365).Scan(
		&f.Revision, &f.InstallationYear, &f.ServiceLifeYears, &f.Criticality,
		&repair, &inspection, &f.Incidents90, &f.Incidents365, &f.Repeat90, &f.SLAIncidents90, &f.LastCondition,
	)

	if repair != nil {
		f.DaysSinceRepair = int(now.Sub(*repair).Hours() / 24)
	}

	if inspection != nil && inspection.Before(now) {
		f.DaysInspectionOverdue = int(now.Sub(*inspection).Hours() / 24)
	}

	return f, e
}

// SavePrediction сохраняет оценку только для той версии фактов, по которой она
// рассчитана. Снимок, обновление паспорта и события попадают в одну транзакцию.
// Повторный CRITICAL не создаёт ещё одного задания на проверку.
func (r *AssetRepoStruct) SavePrediction(ctx context.Context, prediction models.Prediction) error {
	factors, err := json.Marshal(prediction.Factors)
	if err != nil {
		return err
	}

	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var revision int64
	err = tx.QueryRow(ctx, "SELECT risk_facts_revision FROM assets WHERE id=$1 FOR UPDATE", prediction.AssetID).Scan(&revision)
	if err != nil {
		return err
	}
	if revision != prediction.FactsRevision {
		return models.ErrRiskFactsChanged
	}

	critical, err := r.criticalRiskPayload(ctx, tx, prediction)
	if err != nil {
		return err
	}

	_, err = tx.Exec(ctx, `INSERT INTO failure_predictions
		(asset_id,risk_score,risk_level,failure_probability_90d,factors,recommended_action,calculated_at,facts_revision)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, prediction.AssetID, prediction.Score, prediction.Level,
		prediction.Probability, factors, prediction.Action, prediction.CalculatedAt, revision)
	if err != nil {
		return err
	}

	_, err = tx.Exec(ctx, "UPDATE assets SET risk_score=$2,risk_level=$3,updated_at=now() WHERE id=$1",
		prediction.AssetID, prediction.Score, prediction.Level)
	if err != nil {
		return err
	}

	if err := emit(ctx, tx, prediction.AssetID, "asset.RISK_UPDATED", prediction); err != nil {
		return err
	}
	if critical != nil {
		if err := emit(ctx, tx, prediction.AssetID, "asset.RISK_BECAME_CRITICAL", critical); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

// criticalRiskPayload для CRITICAL блокирует объект и возвращает снимок с точкой
// на его геометрии, если прежний риск не был критическим. Иначе возвращает nil, nil;
// отсутствие объекта при критическом расчёте даёт ошибку чтения.
func (r *AssetRepoStruct) criticalRiskPayload(c context.Context, tx pgx.Tx, p models.Prediction) (*CriticalRiskTicketPayload, error) {

	if p.Level != models.RiskCritical {
		return nil, nil
	}

	var old models.RiskLevel
	payload := CriticalRiskTicketPayload{Prediction: p}
	e := tx.QueryRow(c, `SELECT risk_level,id,department_id,name,type,address,ST_Y(ST_PointOnSurface(geometry)),ST_X(ST_PointOnSurface(geometry)) FROM assets WHERE id=$1 FOR UPDATE`, p.AssetID).Scan(&old, &payload.AssetID, &payload.DepartmentID, &payload.Name, &payload.Type, &payload.Address, &payload.Latitude, &payload.Longitude)

	if e != nil {
		return nil, e
	}

	if old == models.RiskCritical {
		return nil, nil
	}

	return &payload, nil
}

// GetPrediction выбирает оценку только для текущей версии фактов и не старше часа:
// календарный возраст и окно инцидентов меняются даже без новых записей.
func (r *AssetRepoStruct) GetPrediction(c context.Context, id uuid.UUID) (*models.Prediction, error) {
	var p models.Prediction
	var raw []byte
	e := r.db.QueryRow(c, `SELECT p.asset_id,p.risk_score,p.risk_level,p.failure_probability_90d,
		p.factors,p.recommended_action,p.calculated_at,p.facts_revision
		FROM failure_predictions p JOIN assets a ON a.id=p.asset_id
		WHERE p.asset_id=$1 AND p.facts_revision=a.risk_facts_revision
			AND p.calculated_at>=now()-interval '1 hour'
		ORDER BY p.calculated_at DESC LIMIT 1`, id).
		Scan(&p.AssetID, &p.Score, &p.Level, &p.Probability, &raw, &p.Action, &p.CalculatedAt, &p.FactsRevision)

	if e == nil {
		e = json.Unmarshal(raw, &p.Factors)
	}

	return &p, e
}

// ListIDs возвращает ID объектов ведомства либо всех объектов при nil d.
// Порядок не задан; отсутствие объектов возвращает как nil без ошибки.
func (r *AssetRepoStruct) ListIDs(c context.Context, d *uuid.UUID) ([]uuid.UUID, error) {
	rows, e := r.db.Query(c, "SELECT id FROM assets WHERE($1::uuid IS NULL OR department_id=$1)", d)

	if e != nil {
		return nil, e
	}

	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID

		if e = rows.Scan(&id); e != nil {
			return nil, e
		}

		out = append(out, id)
	}
	return out, rows.Err()
}
