<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

use App\Models\User;
use App\Models\RefreshToken;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

class AuthController extends Controller
{
    public function register(Request $request)
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'string', 'email', 'max:255', 'unique:users'],
            'password' => ['required', 'string', 'min:8'],
        ]);

        $user = User::create([
            'name' => $data['name'],
            'email' => $data['email'],
            'password' => Hash::make($data['password']),
        ]);

        return response()->json([
            'success' => true,
            'message' => 'User registered successfully.',
            'data' => [
                'user' => $user,
            ]
        ], 201);
    }

    public function login(Request $request)
    {
        $credentials = $request->validate([
            'email' => ['required', 'string', 'email'],
            'password' => ['required', 'string'],
        ]);

        if (! $token = auth('api')->attempt($credentials)) {
            return response()->json([
                'success' => false,
                'message' => 'Unauthorized',
                'data' => null
            ], 401);
        }

        $user = auth('api')->user();
        $familyId = (string) Str::uuid();
        $plainRefreshToken = Str::random(64);
        $tokenHash = hash('sha256', $plainRefreshToken);

        RefreshToken::create([
            'user_id' => $user->id,
            'token_hash' => $tokenHash,
            'token_family_id' => $familyId,
            'expires_at' => now()->addDays(7),
            'is_revoked' => false,
            'is_used' => false,
        ]);

        $accessToken = auth('api')->setTTL(15)
            ->claims(['family' => $familyId])
            ->login($user);

        return response()->json([
            'success' => true,
            'message' => 'Login successful.',
            'data' => [
                'access_token' => $accessToken,
                'refresh_token' => $plainRefreshToken,
                'token_type' => 'Bearer',
                'expires_in' => auth('api')->factory()->getTTL() * 60,
            ]
        ]);
    }

    public function refresh(Request $request)
    {
        $data = $request->validate([
            'refresh_token' => ['required', 'string'],
        ]);

        $hash = hash('sha256', $data['refresh_token']);
        $refreshToken = RefreshToken::where('token_hash', $hash)->first();

        if (! $refreshToken) {
            return response()->json([
                'success' => false,
                'message' => 'invalid_token',
                'data' => null
            ], 401);
        }

        if ($refreshToken->is_revoked) {
            return response()->json([
                'success' => false,
                'message' => 'token_revoked',
                'data' => null
            ], 401);
        }

        if ($refreshToken->expires_at->isPast()) {
            return response()->json([
                'success' => false,
                'message' => 'token_expired',
                'data' => null
            ], 401);
        }

        if ($refreshToken->is_used) {
            RefreshToken::where('token_family_id', $refreshToken->token_family_id)
                ->update(['is_revoked' => true]);

            return response()->json([
                'success' => false,
                'message' => 'token_compromised',
                'data' => null
            ], 401);
        }

        $refreshToken->update(['is_used' => true]);

        $newPlain = Str::random(64);
        $newHash = hash('sha256', $newPlain);

        RefreshToken::create([
            'user_id' => $refreshToken->user_id,
            'token_hash' => $newHash,
            'token_family_id' => $refreshToken->token_family_id,
            'expires_at' => now()->addDays(7),
            'is_revoked' => false,
            'is_used' => false,
        ]);

        $accessToken = auth('api')->setTTL(15)
            ->claims(['family' => $refreshToken->token_family_id])
            ->tokenById($refreshToken->user_id);

        return response()->json([
            'success' => true,
            'message' => 'Token refreshed successfully.',
            'data' => [
                'access_token' => $accessToken,
                'refresh_token' => $newPlain,
                'token_type' => 'Bearer',
                'expires_in' => auth('api')->factory()->getTTL() * 60,
            ]
        ]);
    }

    public function logout()
    {
        try {
            $payload = auth('api')->payload();
            $familyId = $payload->get('family');

            if ($familyId) {
                RefreshToken::where('token_family_id', $familyId)->update(['is_revoked' => true]);
            }

            auth('api')->invalidate();
        } catch (\Exception $e) {
        }

        return response()->json([
            'success' => true,
            'message' => 'Successfully logged out.',
            'data' => null
        ]);
    }

    public function me()
    {
        return response()->json([
            'success' => true,
            'message' => 'User profile retrieved successfully.',
            'data' => auth('api')->user()
        ]);
    }
}
