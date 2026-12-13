<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Workload;

/**
 * Canonical string placed in a workload proof as `bnd`.
 *
 * Both sides call {@see encode()} and the verifier compares that exact string.
 * This class does not read HTTP. A different method, destination, path, query
 * pair, or body produces a different binding.
 *
 * Form: `v1|{METHOD}|{destination}|{path}|{query-sha256}|{body-sha256}`.
 * Query names are sorted. Pairs are `name=value`, joined with `&`.
 * The body hash is SHA-256 of the raw body, including an empty body.
 */
final class RequestBinding
{
    /**
     * @param array<string, string> $query
     */
    public static function encode(
        string $method,
        string $destination,
        string $path,
        array $query,
        string $body,
    ): string {
        if (preg_match('/^[A-Z]{1,16}$/', $method) !== 1) {
            throw new \InvalidArgumentException('Request binding method must be an uppercase token.');
        }
        if (preg_match('/^[a-z0-9][a-z0-9._-]{0,127}$/', $destination) !== 1) {
            throw new \InvalidArgumentException('Request binding destination is not a mesh identifier.');
        }
        if (preg_match('#^/[A-Za-z0-9._~/-]{0,200}$#', $path) !== 1 || str_contains($path, '//')) {
            throw new \InvalidArgumentException('Request binding path is not canonical.');
        }
        foreach (explode('/', $path) as $segment) {
            if ($segment === '.' || $segment === '..') {
                throw new \InvalidArgumentException('Request binding path is not canonical.');
            }
        }
        $names = array_keys($query);
        sort($names);
        $pairs = [];
        foreach ($names as $name) {
            if (preg_match('/^[A-Za-z0-9._~-]{1,64}$/', $name) !== 1) {
                throw new \InvalidArgumentException('Request binding query name is not canonical.');
            }
            $value = $query[$name];
            if (preg_match('/^[A-Za-z0-9._~-]{0,128}$/', $value) !== 1) {
                throw new \InvalidArgumentException('Request binding query value is not canonical.');
            }
            $pairs[] = $name . '=' . $value;
        }
        $encoded = 'v1|' . $method . '|' . $destination . '|' . $path
            . '|' . hash('sha256', implode('&', $pairs))
            . '|' . hash('sha256', $body);
        if (strlen($encoded) > 512) {
            throw new \InvalidArgumentException('Request binding exceeds 512 characters.');
        }

        return $encoded;
    }
}
