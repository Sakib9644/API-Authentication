<?php

namespace Tests\Feature;

use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;
use App\Models\User;
use App\Models\RefreshToken;

class AuthTest extends TestCase
{
    use RefreshDatabase;

    public function test_user_can_register()
    {
        $response = $this->postJson('/api/register', [
            'name' => 'John Doe',
            'email' => 'john@example.com',
            'password' => 'password123',
        ]);

        $response->assertStatus(201)
            ->assertJsonStructure([
                'success',
                'message',
                'data' => ['user'],
            ]);

        $this->assertDatabaseHas('users', [
            'email' => 'john@example.com',
        ]);
    }

    public function test_user_can_login()
    {
        $user = User::factory()->create([
            'password' => bcrypt('password123'),
        ]);

        $response = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'password123',
        ]);

        $response->assertStatus(200)
            ->assertJsonStructure([
                'success',
                'message',
                'data' => [
                    'access_token',
                    'refresh_token',
                    'token_type',
                    'expires_in',
                ],
            ])
            ->assertJson([
                'success' => true,
                'data' => [
                    'token_type' => 'Bearer',
                    'expires_in' => 900,
                ],
            ]);

        $this->assertDatabaseHas('refresh_tokens', [
            'user_id' => $user->id,
            'is_used' => false,
            'is_revoked' => false,
        ]);
    }

    public function test_user_can_access_me_with_valid_token()
    {
        $user = User::factory()->create([
            'password' => bcrypt('password123'),
        ]);

        $loginResponse = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'password123',
        ]);

        $accessToken = $loginResponse->json('data.access_token');

        $response = $this->withHeaders([
            'Authorization' => 'Bearer ' . $accessToken,
        ])->getJson('/api/me');

        $response->assertStatus(200)
            ->assertJson([
                'success' => true,
                'data' => [
                    'email' => $user->email,
                ],
            ]);
    }

    public function test_user_cannot_access_me_with_invalid_token()
    {
        $response = $this->withHeaders([
            'Authorization' => 'Bearer invalid-token',
        ])->getJson('/api/me');

        $response->assertStatus(401)
            ->assertJson([
                'success' => false,
                'message' => 'token_invalid',
            ]);
    }

    public function test_user_can_refresh_token()
    {
        $user = User::factory()->create([
            'password' => bcrypt('password123'),
        ]);

        $loginResponse = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'password123',
        ]);

        $oldRefreshToken = $loginResponse->json('data.refresh_token');

        $response = $this->postJson('/api/refresh', [
            'refresh_token' => $oldRefreshToken,
        ]);

        $response->assertStatus(200)
            ->assertJsonStructure([
                'success',
                'message',
                'data' => [
                    'access_token',
                    'refresh_token',
                    'token_type',
                    'expires_in',
                ],
            ]);

        $this->assertDatabaseHas('refresh_tokens', [
            'token_hash' => hash('sha256', $oldRefreshToken),
            'is_used' => true,
        ]);

        $newRefreshToken = $response->json('data.refresh_token');
        $this->assertDatabaseHas('refresh_tokens', [
            'token_hash' => hash('sha256', $newRefreshToken),
            'is_used' => false,
            'is_revoked' => false,
        ]);
    }

    public function test_refresh_token_reuse_detection()
    {
        $user = User::factory()->create([
            'password' => bcrypt('password123'),
        ]);

        $loginResponse = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'password123',
        ]);

        $refreshTokenPlain = $loginResponse->json('data.refresh_token');

        $firstRefresh = $this->postJson('/api/refresh', [
            'refresh_token' => $refreshTokenPlain,
        ]);
        $firstRefresh->assertStatus(200);

        $secondRefresh = $this->postJson('/api/refresh', [
            'refresh_token' => $refreshTokenPlain,
        ]);

        $secondRefresh->assertStatus(401)
            ->assertJson([
                'success' => false,
                'message' => 'token_compromised',
            ]);

        $tokens = RefreshToken::all();
        foreach ($tokens as $token) {
            $this->assertTrue($token->is_revoked);
        }
    }

    public function test_user_can_logout()
    {
        $user = User::factory()->create([
            'password' => bcrypt('password123'),
        ]);

        $loginResponse = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'password123',
        ]);

        $accessToken = $loginResponse->json('data.access_token');
        $refreshTokenPlain = $loginResponse->json('data.refresh_token');

        $logoutResponse = $this->withHeaders([
            'Authorization' => 'Bearer ' . $accessToken,
        ])->postJson('/api/logout');

        $logoutResponse->assertStatus(200);

        $meResponse = $this->withHeaders([
            'Authorization' => 'Bearer ' . $accessToken,
        ])->getJson('/api/me');
        $meResponse->assertStatus(401);

        $this->assertDatabaseHas('refresh_tokens', [
            'token_hash' => hash('sha256', $refreshTokenPlain),
            'is_revoked' => true,
        ]);
    }

    public function test_access_token_expired_returns_token_expired()
    {
        $user = User::factory()->create([
            'password' => bcrypt('password123'),
        ]);

        $loginResponse = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'password123',
        ]);

        $familyId = RefreshToken::first()->token_family_id;

        \Illuminate\Support\Carbon::setTestNow(now()->subMinutes(30));

        $expiredToken = auth('api')->setTTL(15)
            ->claims(['family' => $familyId])
            ->login($user);

        \Illuminate\Support\Carbon::setTestNow();

        $response = $this->withHeaders([
            'Authorization' => 'Bearer ' . $expiredToken,
        ])->getJson('/api/me');

        $response->assertStatus(401)
            ->assertJson([
                'success' => false,
                'message' => 'token_expired',
            ]);
    }
}
