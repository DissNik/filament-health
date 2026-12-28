<?php

namespace Dissnik\FilamentHealth\Pages\Concerns;

use Illuminate\Http\Request;
use Livewire\Attributes\Locked;

trait HasSelectedHealthRun
{
    #[Locked]
    public ?string $run = null;

    public function mountHasSelectedHealthRun(Request $request): void
    {
        if ($request->query->has('run')) {
            $selector = $request->query('run');
            $this->run = is_string($selector) ? $selector : '';
        }
    }
}
