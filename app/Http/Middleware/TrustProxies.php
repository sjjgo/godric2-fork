<?php

namespace App\Http\Middleware;

use Illuminate\Http\Middleware\TrustProxies as Middleware;
use Illuminate\Http\Request;

class TrustProxies extends Middleware
{
    /**
     * The trusted proxies for this application.
     *
     * Empty by default (trust nothing, use the real connecting IP as-is).
     * Only set TRUSTED_PROXIES if this app is ever deployed behind a real
     * reverse proxy/load balancer, to the specific IP(s) or CIDR range(s)
     * of that proxy — never '*', which would let any client spoof its IP
     * via X-Forwarded-For and defeat IP-based access controls such as the
     * member-check API's whitelist.
     *
     * @var array<int, string>|string|null
     */
    protected $proxies;

    public function __construct()
    {
        $this->proxies = array_values(
            array_filter(
                array_map('trim', explode(',', env('TRUSTED_PROXIES', '')))
            )
        );
    }

    /**
     * The headers that should be used to detect proxies.
     *
     * @var int
     */
    protected $headers =
        Request::HEADER_X_FORWARDED_FOR |
        Request::HEADER_X_FORWARDED_HOST |
        Request::HEADER_X_FORWARDED_PORT |
        Request::HEADER_X_FORWARDED_PROTO |
        Request::HEADER_X_FORWARDED_AWS_ELB;
}
