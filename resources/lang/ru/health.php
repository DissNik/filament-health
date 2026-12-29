<?php

return [

    'deployed_at' => 'Последнее обновление сайта',
    'checked_at' => 'Последняя проверка',
    'unknown_date' => 'Нет данных',
    'all_checks' => 'Все',
    'needs_attention' => 'С замечаниями',
    'none_need_attention' => 'Проверок с замечаниями нет.',
    'no_results' => 'Результатов проверок пока нет.',

    'check_history' => 'Последние результаты',
    'recent_runs' => 'Последние запуски (:count)',
    'latest_run' => 'Последний запуск',
    'saved_run' => 'Сохранённый запуск',
    'view_details' => 'Подробнее',
    'recorded_values' => 'Записанные значения',
    'back_to_latest' => 'К последним результатам',
    'run_unavailable' => 'Этот запуск больше недоступен.',

    'status_labels' => [
        'maintenance' => 'Обслуживание',
        'ok' => 'В норме',
        'failed' => 'Критично',
        'warning' => 'Предупреждение',
        'crashed' => 'Сбой проверки',
        'skipped' => 'Пропущено',
        'other' => 'Неизвестно',
    ],

    'status_groups' => [
        'failed' => 'Критично',
        'warning' => 'Предупреждения',
        'crashed' => 'Сбои проверок',
        'skipped' => 'Пропущенные проверки',
    ],

    'status_counts' => [
        'maintenance' => 'Обслуживание: :count',
        'ok' => 'В норме: :count',
        'other' => 'Прочие: :count',
        'failed' => 'Критично: :count',
        'crashed' => 'Сбоев проверок: :count',
        'warning' => 'Предупреждений: :count',
        'skipped' => 'Пропущено: :count',
    ],

    'pages' => [
        'health_check_results' => [
            'buttons' => [
                'refresh' => 'Обновить',
                'run_checks' => 'Запустить проверки',
            ],

            'heading' => 'Состояние приложения',

            'navigation' => [
                'group' => 'Настройки',
                'label' => 'Состояние приложения',
            ],

            'notifications' => [
                'check_results' => 'Результаты проверки от :lastRanAt',
                'results_refreshed' => 'Результаты проверки обновлены',
            ],
        ],
    ],

];
