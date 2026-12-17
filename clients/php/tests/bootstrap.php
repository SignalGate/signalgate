<?php

declare(strict_types=1);

// The suite's bootstrap: Composer's autoloader, and the host's proxy
// settings kept away from the stubs, which are on loopback (libcurl reads
// these variables itself). A test that exercises a proxy sets its own.
require dirname(__DIR__) . '/vendor/autoload.php';

foreach (['http_proxy', 'HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy', 'NO_PROXY', 'no_proxy', 'HTTP_PROXY',
    'CURL_CA_BUNDLE', 'SSL_CERT_FILE'] as $name) {
    putenv($name);
}
putenv('NO_PROXY=127.0.0.1,localhost');
