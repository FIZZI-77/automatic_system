# CI/CD setup

Новый workflow заменяет старый `.github/workflows/ci.yml`.

## Branch mapping

- `pull_request -> main/master`: только CI, Docker images собираются, но не публикуются и deploy не выполняется.
- `feature/**`: CI + build/push GHCR + deploy в `development`.
- `main` или `master`: CI + build/push GHCR + deploy в `production`.

В текущем GitHub-репозитории на момент подготовки workflow существует `main`, а `master` не найден.
Workflow оставляет поддержку обоих имён, поэтому после переименования branch ничего менять не придётся.

## Что workflow теперь проверяет

- gofmt
- go vet
- `go test -race`
- Docker Compose config
- `local`, `dev`, `prod` Kustomize overlays
- client-side Kubernetes validation
- отсутствие `:dev`/`:latest` для собственных production application images
- сборку всех application images
- сборку всех migrator images
- ClickHouse init image

Старый CI проверял только часть Go-модулей и собирал только часть image matrix.
Новый workflow покрывает сервисы, которые уже присутствуют в актуальном `k8s`.

## GitHub Environments

Создай два GitHub Environment:

- `development`
- `production`

Для `production` рекомендуется включить Required reviewers.

В каждом Environment должны быть secrets:

### Required

`KUBECONFIG_B64`
: base64 содержимое kubeconfig нужного кластера.

`RUNTIME_ENV_B64`
: base64 содержимое env-файла в формате `KEY=value`, из которого создаётся `runtime-secrets`.

`JWT_PRIVATE_KEY_B64`
: base64 PEM private key для `jwt-private-key`.

`JWT_PUBLIC_KEY_B64`
: base64 PEM public key для `jwt-public-key`.

### Optional for private GHCR packages

`GHCR_PULL_USERNAME`
: GitHub user / machine user.

`GHCR_PULL_TOKEN`
: PAT с `read:packages`.

Локальное и производственное развёртывания создают из этих значений
`imagePullSecret` с именем `ghcr-pull`. Если все GHCR packages публичные, эти
два secret не нужны.

## PowerShell: как получить Base64

Kubeconfig:

```powershell
[Convert]::ToBase64String(
  [IO.File]::ReadAllBytes("$HOME\.kube\config")
)
```

runtime.env:

```powershell
[Convert]::ToBase64String(
  [IO.File]::ReadAllBytes(".\runtime.env")
)
```

JWT private:

```powershell
[Convert]::ToBase64String(
  [IO.File]::ReadAllBytes(".\private.pem")
)
```

JWT public:

```powershell
[Convert]::ToBase64String(
  [IO.File]::ReadAllBytes(".\public.pem")
)
```

## GHCR permissions

Workflow использует:

```yaml
permissions:
  contents: read
  packages: write
```

и `GITHUB_TOKEN` для публикации packages из Actions.

Имена packages согласованы с prod/dev overlays:

```text
ghcr.io/fizzi-77/automatic-system-api-gateway
ghcr.io/fizzi-77/automatic-system-auth
...
ghcr.io/fizzi-77/automatic-system-location
...
```

Каждый push получает immutable tag:

```text
sha-<12 символов commit SHA>
```

Дополнительно публикуется branch tag для удобства просмотра, но Kubernetes overlays используют только immutable SHA.

## Порядок deploy

Перед локальным deploy веток `test`, `feature` и `feature/**` job
`check-local-server` на `ubuntu-latest` проверяет
`https://fizzi.tail2c9430.ts.net/livez`. Выполняются две попытки по 10 секунд
с паузой 5 секунд; только HTTP 200 разрешает deploy. Если сервер выключен,
туннель недоступен или API Gateway не отвечает на `/livez`, `deploy-local`
получает статус `skipped`, не попадая в очередь локального runner.
CI и публикация образов продолжают работать независимо от доступности сервера.

URL можно переопределить repository variable `LOCAL_DEPLOY_HEALTH_URL`
(HTTPS endpoint, возвращающий HTTP 200). Проверка использует repository variable,
а не переменную Environment. Она не требует дополнительных secrets.
Проверяется доступность сервера через API Gateway, а не сам ARC listener:
если listener остановлен при работающем `/livez` или сервер выключится после
проверки, deploy всё ещё может ждать runner. Если сам Gateway сломан,
для восстановления потребуется исправить его вручную или указать другой
доступный liveness endpoint. После включения сервера пропущенный deploy
нужно запустить повторно через Re-run jobs или новым push.

Deploy выполняется фазами:

1. namespace;
2. secrets;
3. infra;
4. ожидание Ready;
5. удаление старых migration Jobs;
6. создание migration Jobs с новым image tag;
7. ожидание `Complete`;
8. apps;
9. ожидание rollout;
10. для production — NetworkPolicy.

Это сделано специально: обычный `kubectl apply -k overlays/...` одновременно запускает infra, migrations и приложения,
а Kubernetes Job нельзя просто обновить новым Pod template после выполнения — template Job immutable.

### Какой API Gateway попадёт на локальный стенд

Ветки `test`, `feature` и `feature/**` используют один `deploy/local`. На каждом push в эти ветки CI собирает API Gateway из проверяемого коммита с тегом `sha-<12 символов>`, даже если менялся только интерфейс или документация. Слои Docker кешируются. При доступном стенде этот тег записывается в `globalImage.tags.api-gateway`; CI ждёт, пока его получит `api-gateway-primary`. Остальные образы по-прежнему выбираются по изменениям. Правило действует для веток, в которых уже есть эта версия workflow.

Это важно после пропущенного деплоя: зелёный CI при выключенном стенде не доказывает, что в кластере уже есть нужные маршруты. После выкладки проверьте тег в `deploy/local:k8s/flux/clusters/local-ha/applications-values.yaml` и образ в кластере:

```powershell
kubectl -n automatic-system get deployment api-gateway-primary -o jsonpath='{.spec.template.spec.containers[0].image}'
```

Без авторизации запросы `GET /tickets/list?limit=1` и `GET /departments/list?limit=1` через входной адрес стенда должны вернуть 401, а не 404. После входа под тестовым диспетчером откройте оба списка: для проверки доступа к данным ожидается 200. Эти действия не создают заявок.

## Важный момент по production promotion

Сейчас `main/master` build заново публикует image для SHA production commit.

Это безопасная первая версия CI/CD, но следующий уровень зрелости — promotion by digest:
feature build -> проверенный digest -> prod использует ТОТ ЖЕ digest без rebuild.

Это можно добавить после того, как dev/prod pipeline стабильно заработает.

## Проверка workflow до push

После замены файлов:

```powershell
git diff -- .github\workflows\ci.yml
kubectl kustomize .\k8s\overlays\dev > $null
kubectl kustomize .\k8s\overlays\prod > $null
```

После push открой Actions и проверь matrix jobs.

## Рекомендуемая branch protection

Для `main`/`master`:

- Require pull request before merging
- Require status checks:
  - Go jobs
  - Validate Docker Compose
  - Validate Kubernetes overlays
  - image build jobs
- Require branch to be up to date
- Block force push

Для production GitHub Environment:

- Required reviewers
- Prevent self-review (если доступно на плане)
