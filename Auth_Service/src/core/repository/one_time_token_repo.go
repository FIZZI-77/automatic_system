package repository

import (
	"context"
	"errors"
	"fmt"

	"auth/models"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/sirupsen/logrus"
)

type OneTimeTokenRepoStruct struct {
	writeDB DBTX
	readDB  DBTX
}

// NewOneTimeTokenRepoStruct создаёт хранилище одноразовых токенов с отдельным чтением при его наличии.
func NewOneTimeTokenRepoStruct(writeDB DBTX, readDB ...DBTX) *OneTimeTokenRepoStruct {
	reader := writeDB

	if len(readDB) > 0 && readDB[0] != nil {
		reader = readDB[0]
	}

	return &OneTimeTokenRepoStruct{
		writeDB: writeDB,
		readDB:  reader,
	}
}

// CreateOneTimeToken сохраняет хеш, назначение и срок токена, дополняя token полями ID и CreatedAt.
// При наличии транзакции в ctx использует её для вставки.
func (r *OneTimeTokenRepoStruct) CreateOneTimeToken(ctx context.Context, token *models.OneTimeToken) error {
	const query = `
		INSERT INTO one_time_tokens (
			user_id, token_hash, type, expires_at, used_at
		) VALUES ($1, $2, $3, $4, $5)
		RETURNING id, created_at
	`

	err := commandExec(ctx, r.writeDB).QueryRow(
		ctx,
		query,
		token.UserID,
		token.TokenHash,
		token.Type,
		token.ExpiresAt,
		token.UsedAt,
	).Scan(&token.ID, &token.CreatedAt)

	if err != nil {
		return fmt.Errorf("one_time_token_repo: CreateOneTimeToken(): %w", err)
	}

	logrus.Printf("one-time token created: id=%s type=%s user_id=%s", token.ID, token.Type, token.UserID)
	return nil
}

// GetOneTimeTokenByHashAndType читает токен по хешу и назначению без проверки срока и used_at.
// При отсутствии записи возвращает обёрнутую pgx.ErrNoRows.
func (r *OneTimeTokenRepoStruct) GetOneTimeTokenByHashAndType(ctx context.Context, tokenHash string, tokenType models.TokenType) (*models.OneTimeToken, error) {
	var token models.OneTimeToken

	const query = `
		SELECT id, user_id, token_hash, type, expires_at, used_at, created_at
		FROM one_time_tokens
		WHERE token_hash = $1 AND type = $2
	`

	err := r.readDB.QueryRow(ctx, query, tokenHash, tokenType).Scan(
		&token.ID,
		&token.UserID,
		&token.TokenHash,
		&token.Type,
		&token.ExpiresAt,
		&token.UsedAt,
		&token.CreatedAt,
	)

	if err != nil {

		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("one_time_token_repo: GetOneTimeTokenByHashAndType(): token not found: %w", err)
		}

		return nil, fmt.Errorf("one_time_token_repo: GetOneTimeTokenByHashAndType(): %w", err)
	}

	return &token, nil
}

// MarkOneTimeTokenUsed устанавливает used_at только для ещё не использованного токена.
// Возвращает ошибку при отсутствующем либо уже использованном токене; срок не проверяет.
func (r *OneTimeTokenRepoStruct) MarkOneTimeTokenUsed(ctx context.Context, tokenID uuid.UUID) error {
	const query = `
		UPDATE one_time_tokens
		SET used_at = NOW()
		WHERE id = $1 AND used_at IS NULL
	`

	result, err := commandExec(ctx, r.writeDB).Exec(ctx, query, tokenID)

	if err != nil {
		return fmt.Errorf("one_time_token_repo: MarkOneTimeTokenUsed(): %w", err)
	}

	rowsAffected := result.RowsAffected()

	if rowsAffected == 0 {
		return fmt.Errorf("one_time_token_repo: MarkOneTimeTokenUsed(): token not found or already used")
	}

	return nil
}

// RevokeUnusedTokensByUserIDAndType помечает использованными все неистёкшие токены
// пользователя указанного назначения. Отсутствие подходящих записей допускает.
func (r *OneTimeTokenRepoStruct) RevokeUnusedTokensByUserIDAndType(ctx context.Context, userID uuid.UUID, tokenType models.TokenType) error {
	const query = `
		UPDATE one_time_tokens
		SET used_at = NOW()
		WHERE user_id = $1
		  AND type = $2
		  AND used_at IS NULL
		  AND expires_at > NOW()
	`

	_, err := commandExec(ctx, r.writeDB).Exec(ctx, query, userID, tokenType)

	if err != nil {
		return fmt.Errorf("one_time_token_repo: RevokeUnusedTokensByUserIDAndType(): %w", err)
	}

	return nil
}

// ReplaceDeliveredToken сериализует выдачи по пользователю и назначению. После успешной
// замены действует одна ссылка этого назначения; при ошибке остаётся предыдущая.
func (r *OneTimeTokenRepoStruct) ReplaceDeliveredToken(ctx context.Context, token *models.OneTimeToken) error {
	return withTransaction(ctx, r.writeDB, "ReplaceDeliveredToken", func(tx DBTX) error {
		// Отдельный замок выдачи не меняет порядок блокировок у потребителя ссылки.
		scope := token.UserID.String() + ":" + string(token.Type)
		const lock = `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`
		if _, err := tx.Exec(ctx, lock, scope); err != nil {
			return fmt.Errorf("lock link replacement: %w", err)
		}

		tokens := NewOneTimeTokenRepoStruct(tx)
		if err := tokens.RevokeUnusedTokensByUserIDAndType(ctx, token.UserID, token.Type); err != nil {
			return err
		}

		return tokens.CreateOneTimeToken(ctx, token)
	})
}
