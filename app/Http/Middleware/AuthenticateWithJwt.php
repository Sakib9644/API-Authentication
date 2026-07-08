<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

use Tymon\JWTAuth\Facades\JWTAuth;
use Tymon\JWTAuth\Exceptions\TokenExpiredException;
use Tymon\JWTAuth\Exceptions\TokenInvalidException;
use Tymon\JWTAuth\Exceptions\JWTException;

class AuthenticateWithJwt
{
    public function handle(Request $request, Closure $next): Response
    {
        try {
            if (! $user = JWTAuth::parseToken()->authenticate()) {
                return response()->json([
                    'success' => false,
                    'message' => 'user_not_found',
                    'data' => null
                ], 404);
            }

            $payload = JWTAuth::getPayload();
            $familyId = $payload->get('family');

            if ($familyId) {
                $isFamilyActive = \App\Models\RefreshToken::where('token_family_id', $familyId)
                    ->where('is_revoked', false)
                    ->exists();

                if (! $isFamilyActive) {
                    try {
                        JWTAuth::invalidate();
                    } catch (\Exception $e) {
                    }
                    return response()->json([
                        'success' => false,
                        'message' => 'token_invalid',
                        'data' => null
                    ], 401);
                }
            }
        } catch (TokenExpiredException $e) {
            return response()->json([
                'success' => false,
                'message' => 'token_expired',
                'data' => null
            ], 401);
        } catch (TokenInvalidException $e) {
            return response()->json([
                'success' => false,
                'message' => 'token_invalid',
                'data' => null
            ], 401);
        } catch (JWTException $e) {
            return response()->json([
                'success' => false,
                'message' => 'token_absent',
                'data' => null
            ], 401);
        }

        return $next($request);
    }
}
