<?php

declare(strict_types=1);

/**
 * Test bootstrap.
 *
 * Order, most specific first:
 *   1. vendor/autoload.php  — composer-installed (CI)
 *   2. HKM_KERNEL_PATH      — an explicit kernel checkout
 *   3. ../../../PHP         — the conventional workspace layout
 *
 * The kernel's own vendor tree carries the AWS SDK, Flysystem, the CLI runtime
 * and the Ground test doubles this suite uses, so it is enough on its own.
 */

$pluginRoot = \dirname(__DIR__);

if (is_file($pluginRoot . '/vendor/autoload.php')) {
    require_once $pluginRoot . '/vendor/autoload.php';
} else {
    $kernelRoot = getenv('HKM_KERNEL_PATH') ?: \dirname($pluginRoot, 3) . '/PHP';
    if (!is_file($kernelRoot . '/vendor/autoload.php')) {
        fwrite(STDERR, "\nCannot find the kernel's vendor/autoload.php. Run `composer install` or set HKM_KERNEL_PATH.\n\n");
        exit(1);
    }
    require_once $kernelRoot . '/vendor/autoload.php';

    // Prepended so this checkout wins over any copy the kernel's autoloader knows.
    spl_autoload_register(static function (string $class) use ($pluginRoot): void {
        $map = [
            'Tests\\Unit\\Plugins\\Storage\\Support\\' => $pluginRoot . '/tests/Support/',
            'Plugins\\Storage\\'                       => $pluginRoot . '/',
        ];
        foreach ($map as $prefix => $base) {
            if (str_starts_with($class, $prefix)) {
                $path = $base . str_replace('\\', '/', substr($class, \strlen($prefix))) . '.php';
                if (is_file($path)) {
                    require_once $path;
                }

                return;
            }
        }
    }, true, true);

    require_once $pluginRoot . '/Support/helpers.php';
}
