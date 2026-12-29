<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('health_check_changes', function (Blueprint $table): void {
            $table->id();
            $table->string('environment', 48);
            $table->string('check_name', 64);
            $table->bigInteger('checked_at');
            $table->bigInteger('deployed_at')->nullable();
            $table->json('payload');
            $table->index(['environment', 'check_name', 'id']);
            $table->index(['environment', 'id']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('health_check_changes');
    }
};
