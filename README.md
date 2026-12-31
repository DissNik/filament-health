# Filament Health

Плагин Filament для [Spatie Laravel Health](https://github.com/spatie/laravel-health). Это самостоятельный форк [проекта Shuvro Roy](https://github.com/shuvroroy/filament-spatie-laravel-health) под [лицензией MIT](LICENSE.md). Для PHP 8.2+, Filament 4 и 5.

Страница результатов и виджет используют одни и те же карточки. Каждая проверка запускается отдельно и хранит свой результат. Вы выбираете состав проверок, названия, группы и права доступа в приложении.

## Установка из GitHub

Добавьте запись в массив `repositories` корневого `composer.json`.

```json
{
    "type": "vcs",
    "url": "https://github.com/DissNik/filament-health",
    "only": ["dissnik/filament-health"]
}
```

```bash
composer require dissnik/filament-health:^4.0
php artisan filament:assets
```

Для перехода с исходного пакета уберите `shuvroroy/filament-spatie-laravel-health` из `require`, добавьте `dissnik/filament-health` и замените импорты по примеру ниже. Идентификатор плагина и пространство имён переводов остаются `filament-spatie-health`. Одновременно подключать оба плагина нельзя.

Настройте хранилище в `config/health.php`. Для стандартного хранилища Eloquent нужны миграции Spatie, публикуемые через `php artisan vendor:publish --tag=health-migrations`. Для JSON достаточно настроить диск и путь к файлу. Без дополнительного хранилища плагин не создаёт таблиц.

## Регистрация

В методе `boot()` провайдера приложения зарегистрируйте выбранные проверки. Автоматически пакет ничего не включает. Например, шесть проверок можно вывести четырьмя карточками.

```php
use Dissnik\FilamentHealth\Checks\ComposerUpdatesCheck;
use Dissnik\FilamentHealth\Checks\DependencySecurityCheck;
use Dissnik\FilamentHealth\Checks\NpmUpdatesCheck;
use Spatie\Health\Checks\Checks\DatabaseCheck;
use Spatie\Health\Checks\Checks\UsedDiskSpaceCheck;
use Spatie\Health\Facades\Health;

Health::checks([
    DatabaseCheck::new()->label('База данных'),
    UsedDiskSpaceCheck::new()->label('Использование диска'),
    DependencySecurityCheck::new()->name('ComposerSecurity')->label('Уязвимости Composer'),
    ComposerUpdatesCheck::new()->label('Обновления Composer'),
    DependencySecurityCheck::new()->npm()->name('NpmSecurity')->label('Уязвимости npm'),
    NpmUpdatesCheck::new()->label('Обновления npm'),
]);
```

В провайдере панели подключите плагин. Здесь `viewHealth` и `runHealthChecks` обозначают права, которые определяет приложение.

```php
use Dissnik\FilamentHealth\FilamentHealthPlugin;

$panel->plugin(FilamentHealthPlugin::make()
    ->authorize(fn (): bool => auth()->user()?->can('viewHealth') === true)
    ->authorizeRunChecks(fn (): bool => auth()->user()?->can('runHealthChecks') === true)
    ->group('Пакеты Composer', 'heroicon-o-cube', ['ComposerSecurity', 'ComposerUpdates'])
    ->group('Пакеты npm', 'heroicon-o-code-bracket', ['NpmSecurity', 'NpmUpdates'])
    ->dashboardWidget());
```

`group()` принимает название, иконку и упорядоченный список технических имён. Имя может входить только в одну группу. Пустая группа не отображается. Проверки вне групп сохраняют собственные карточки. В «Подробнее» доступны результаты каждого участника. Для Eloquent виджет показывает до 12 запусков, в деталях доступны последние 10 результатов каждой проверки. Для JSON используется последний снимок.

Доступ к странице и запуску по умолчанию открыт пользователям панели. Для собственного класса страницы укажите `usingPage(MyResults::class)` и наследуйте `Dissnik\FilamentHealth\Pages\HealthCheckResults`. Методы `navigationGroup()`, `navigationSort()`, `navigationIcon()` и `navigationLabel()` настраивают навигацию. Чтобы вывести отдельные скалярные значения метаданных в подробностях, передайте `checkMetadata(['UsedDiskSpace' => ['disk_space_used_percentage' => 'Занято, %']])`. Учитывайте, что полное сообщение самой проверки также видно в подробностях.

## Статусы и язык

Приоритет общей карточки от высшего к низшему — «Критично», «Сбой проверки», «Предупреждение», «Пропущено», «Обслуживание», «В норме». В «С замечаниями» входят первые три статуса. Для исключения пропущенных проверок установите `health.treat_skipped_as_failure` в `false`. Значение `true` сохраняет поведение Spatie и включает пропущенные проверки в выборку.

Аудит отмечает уровни `high` и `critical` как `failed`. Другие находки, включая неизвестный уровень, дают `warning`. При неполном отчёте аудита возвращается `crashed`. Обычные обновления имеют статус `warning` в Spatie и отображаются как «Обслуживание». Блокировка совместимой версии по соображениям безопасности остаётся предупреждением. При группировке каждая карточка учитывается в счётчике один раз.

В карточках Composer и npm видно количество уязвимостей. В «Подробнее» рядом с уровнем риска каждой уязвимости указана её оценка CVSS по шкале от 0 до 10, если она известна. Карточка PHP по-прежнему показывает максимальный известный балл. Оценка не меняет статус проверки.

В подробностях Composer и npm записи разделены по проверкам. Число рядом со статусом равно количеству строк, включая заблокированные обновления. У одного пакета может быть несколько уязвимостей. Каждая получает свою строку. Новые отчёты сохраняют описание и ссылку в полях `meta.packages[].title` и `meta.packages[].url`. В отчётах 4.2 эти данные берутся из текста соответствующей записи. Если однозначно сопоставить строки нельзя, сохраняется исходное сообщение проверки.

После обновления с 4.2 опубликуйте стили командой `php artisan filament:assets`. Миграции и одновременное обновление Pulse Agent не требуются.

Каждый сайт собирает отчёт самостоятельно. Для проверок не нужны Quorbis Pulse, токен GitHub или публикация плагина на Packagist. GitHub API не используется. Для открытых репозиториев нужен Git с доступом по HTTPS к github.com. Composer получает метаданные обычных пакетов из настроенных реестров, включая Packagist. Для проверки версий самого плагина он читает ветки и теги Git.

Для CVSS плагин использует балл из отчёта аудита или записи CVE. Если у зависимости есть ссылка на бюллетень GitHub и в отчёте нет балла, плагин читает оценку с публичной HTML-страницы бюллетеня. Он проверяет адрес страницы и не переходит по перенаправлениям. За запуск одной проверки выполняется до пяти дополнительных запросов с таймаутом две секунды каждый. Оценки кешируются на сутки, ответы без оценки — на час. При недоступности источника находка остаётся в отчёте без балла. Открытие панели дополнительных запросов не вызывает.

В сохранённом отчёте Spatie поле `meta.cvss_max` содержит максимальный известный балл проверки, а `meta.packages[].cvss` — балл конкретной находки Composer или npm. Оба поля необязательны. Для передачи в Quorbis Pulse нужна поддержка CVSS в агенте и панели.

Переводы интерфейса находятся в `resources/lang`. Русские и английские сообщения проверок вынесены в `checks.php`. Переопределения Laravel читаются из `lang/vendor/filament-spatie-health/{locale}`. Для замены названий ранее сохранённых проверок задайте в `health.php` массив `labels` с техническими именами в ключах.

## Дополнительные проверки

```php
use Dissnik\FilamentHealth\Checks\DomainExpirationCheck;
use Dissnik\FilamentHealth\Checks\LinuxMemoryCheck;
use Dissnik\FilamentHealth\Checks\PhpRuntimeSecurityCheck;
use Dissnik\FilamentHealth\Checks\SslCertificateCheck;
use Spatie\Health\Checks\Checks\DatabaseSizeCheck;
use Spatie\Health\Checks\Checks\PingCheck;
use Spatie\Health\Checks\Checks\QueueCheck;
use Spatie\Health\Checks\Checks\ScheduleCheck;
use Spatie\Health\Facades\Health;

Health::checks([
    DomainExpirationCheck::new()->displayTimezone('UTC'),
    PhpRuntimeSecurityCheck::new(),
    SslCertificateCheck::new()->host('example.org'),
    LinuxMemoryCheck::new()->thresholds(warning: 85, critical: 95),
    DatabaseSizeCheck::new()->failWhenSizeAboveGb(5),
    PingCheck::new()->url('https://example.org')->method('GET')->timeout(5),
    QueueCheck::new()->failWhenHealthJobTakesLongerThanMinutes(5),
    ScheduleCheck::new()->heartbeatMaxAgeInMinutes(3),
]);
```

- `DomainExpirationCheck` берёт домен из `APP_URL`. Для .ru, .su и .рф используется WHOIS ТЦИ, для остальных поддерживаемых зон — Public Suffix List и RDAP. Нужны intl, для RDAP также cURL с `CURLOPT_PREREQFUNCTION`. Остаток до 30 дней даёт предупреждение, до 7 дней включительно — критический статус. Отсутствие даты даёт предупреждение.
- `SslCertificateCheck` принимает доверенное имя хоста без пути и порта. Проверяет цепочку и имя в TLS на порту 443 через cURL и OpenSSL. При 4–14 днях до окончания выдаёт предупреждение. При остатке до 3 дней или недействительном сертификате статус критический. Ошибка получения данных означает сбой.
- `LinuxMemoryCheck` использует `MemTotal` и `MemAvailable` из `/proc/meminfo`. Укажите два порога в процентах. Измеряется память системы, видимая процессу, включая общую память узла при такой конфигурации контейнера.
- `PhpRuntimeSecurityCheck` проверяет версию текущего процесса по диапазонам версий из [записей PHP Group в CIRCL](https://vulnerability.circl.lu/api/) и исправлениям текущей ветки из [журнала выпусков PHP](https://www.php.net/ChangeLog-8.php). Это позволяет учитывать бюллетени без CVE. Дубликаты исключаются. Если основной источник недоступен или отчёт неполон, проверка возвращает статус сбоя. Неудачный запрос дополнительной оценки CVSS сохраняет находку без балла. Версии CLI и PHP-FPM могут различаться.
- Проверки Composer и npm запускают штатные команды аудита по lock-файлам. И аудит, и подбор совместимых версий работают на временных копиях манифестов и lock-файлов без установки зависимостей и запуска скриптов. В копии Composer отключена работа через API GitHub, кеш Git изолирован для каждого запуска. npm обращается к registry.npmjs.org без настроек из файлов .npmrc. Явные адреса API GitHub в качестве источника репозитория Composer или зависимости npm отклоняются до запуска команды. Нужны исполняемые Composer, Git, Node и npm. На macOS поддерживается Herd. Команды обращаются к внешним реестрам и могут передавать сведения о зависимостях. Перед подключением проверьте доступность приватных репозиториев и ограничения на отправку имён пакетов. Пути к локальным зависимостям во временной копии могут быть недоступны.

Из Spatie также доступны `BackupsCheck` для доступных приложению резервных копий, `CacheCheck`, `EnvironmentCheck`, `DebugModeCheck`, `DatabaseConnectionCountCheck`, `DatabaseTableSizeCheck`, `RedisCheck`, `RedisMemoryUsageCheck`, `OptimizedAppCheck`, `HorizonCheck`, `MeilisearchCheck`, `ReverbCheck` и `FlareErrorOccurrenceCountCheck`. Конкретный набор зависит от версии Spatie. Пользовательские проверки регистрируются тем же способом.

## Расписание

Только при использовании `ScheduleCheck` и `QueueCheck` добавьте соответствующие команды в расписание приложения. Для очереди нужен работающий обработчик. Частоту основного отчёта задаёт проект.

```php
use Illuminate\Support\Facades\Schedule;

Schedule::command('health:schedule-check-heartbeat')->everyMinute();
Schedule::command('health:queue-check-heartbeat')->everyMinute();
Schedule::command('health:check --no-notification')->everyFiveMinutes()->withoutOverlapping();
```

При остановке самого планировщика автоматический отчёт перестаёт обновляться. Смотрите время последнего запуска или запустите проверки вручную.

## Разработка

Для локальных тестов укажите `DB_CONNECTION=pgsql` и реквизиты отдельной пустой тестовой PostgreSQL. Набор использует сброс схемы. Команды пакета — `composer test` и `composer analyse`. Для пересборки стилей выполните `npm ci` и `npm run build`.

## Дата обновления сайта

После успешной публикации в корне активного релиза запишите `date +%s > DEPLOYED_AT`. Страница показывает время публикации и время последнего отчёта отдельно, в часовом поясе приложения. Если отметки нет или она недостоверна, дата публикации неизвестна. При откате используется файл вернувшегося релиза.

## Бессрочная история проверок

В массив `health.result_stores` после текущего хранилища добавьте `\Dissnik\FilamentHealth\History\HistoryStore::class => []`. Выполните `php artisan migrate` и обновите стили командой `php artisan filament:assets`. Миграция регистрируется только при включённой истории. Первое хранилище по-прежнему отвечает за последний отчёт. Если БД недоступна, JSON сохранится, но запись истории может быть потеряна.

Вкладка «История» на странице здоровья показывает по 10 изменений выбранной проверки. Первая успешная проверка задаёт исходное состояние. Повторные совпадающие результаты не создают запись. Таблица `health_check_changes` хранит результаты отдельно по окружениям без автоматического удаления. Тексты исключений и произвольные поля метаданных в неё не попадают. Смена версий показывается только при наличии однозначной версии пакета в lock-файле. При пропущенной или сорвавшейся проверке сохраняется сравнение с последним известным результатом.
