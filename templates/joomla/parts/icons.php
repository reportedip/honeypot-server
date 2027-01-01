<?php

/**
 * Icon shapes as CSS masks, so the markup keeps Joomla's empty icon spans.
 */

$shapes = [
    'user'          => '<circle cx="8" cy="4.500" r="3.500"/><path d="M1 15c0-4 3-6 7-6s7 2 7 6z"/>',
    'users'         => '<circle cx="5" cy="5" r="3"/><circle cx="11.500" cy="6" r="2.500"/><path d="M0 14c0-3 2-5 5-5s5 2 5 5zM11 14h5c0-3-2-4.500-5-4.300"/>',
    'folder-open'   => '<path d="M0 3h6l2 2h6v2H3L0 13zM3.500 8H16l-2.500 6H1z"/>',
    'calendar'      => '<path d="M3 0h2v2h6V0h2v2h2v3H1V2h2zM1 6h14v10H1z"/>',
    'chevron-right' => '<path d="M5 1 12 8 5 15 3.500 13.500 9 8 3.500 2.500z"/>',
    'search'        => '<path d="M6.500 0a6.500 6.500 0 1 0 3.900 11.700L14.600 16 16 14.600l-4.300-4.200A6.500 6.500 0 0 0 6.500 0m0 2a4.500 4.500 0 1 1 0 9 4.500 4.500 0 0 1 0-9"/>',
    'home'          => '<path d="M8 1 0 8h2v7h4v-5h4v5h4V8h2z"/>',
    'bars'          => '<path d="M0 2h16v2H0zM0 7h16v2H0zM0 12h16v2H0z"/>',
    'file-alt'      => '<path d="M2 0h7v5h5v11H2zM10 0l4 4h-4z"/>',
    'list'          => '<path d="M0 2h3v3H0zM5 2h11v3H5zM0 7h3v3H0zM5 7h11v3H5zM0 12h3v3H0zM5 12h11v3H5z"/>',
    'puzzle-piece'  => '<path d="M0 5h4a2.500 2.500 0 1 1 4 0h4v4a2.500 2.500 0 1 1 0 4v3H0z"/>',
    'wrench'        => '<path d="M15.500 3.500 12 7 9 4 12.500.5A5 5 0 0 0 6 7L0 13l3 3 6-6a5 5 0 0 0 6.500-6.500"/>',
    'images'        => '<path fill-rule="evenodd" d="M0 2h16v12H0zm2 10h12L10 6 7 10 5 8z"/>',
    'cube'          => '<path d="M8 0l7 3-7 3-7-3zM0 5l7 3v8l-7-3zM16 5v8l-7 3V8z"/>',
    'plug'          => '<path d="M4 0h2v4h4V0h2v4h2v3a6 6 0 0 1-5 6v3H7v-3a6 6 0 0 1-5-6V4h2z"/>',
    'cog'           => '<path fill-rule="evenodd" d="M6.500 0h3l.5 2.500 2 1 2.300-1 1.500 2.600L14 7v2l1.800 1.900-1.500 2.600-2.300-1-2 1-.5 2.500h-3L6 13.500l-2-1-2.300 1L.2 10.900 2 9V7L.2 5.100l1.500-2.600 2.300 1 2-1zM8 5.500a2.500 2.500 0 1 0 0 5 2.500 2.500 0 0 0 0-5"/>',
    'external-link-alt' => '<path d="M9 0h7v7l-2.500-2.500L7 11 5 9l6.500-6.500zM0 3h7v2H2v9h9V9h2v7H0z"/>',
];
$css = '[class*=" icon-"],[class^="icon-"]{background:currentColor;display:inline-block;height:1em;mask:var(--icon) center/contain no-repeat;vertical-align:-.125em;width:1em}.icon-fw{width:1.25em}';
foreach ($shapes as $name => $shape) {
    $css .= '.icon-' . $name . '{--icon:url("data:image/svg+xml,' . rawurlencode('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">' . $shape . '</svg>') . '")}';
}

return $css;
