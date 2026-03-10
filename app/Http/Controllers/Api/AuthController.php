<?php

namespace App\Http\Controllers\Api;

use App\Models\User;
use Illuminate\Http\Request;
use App\Http\Controllers\Controller;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Validator;
use Laravel\Socialite\Facades\Socialite;
use Illuminate\Support\Str;
use Exception;

class AuthController extends Controller
{
    public function redirectToGoogle()
    {
        try {
            $url = Socialite::driver('google')->stateless()->redirect()->getTargetUrl();
            
            return response()->json([
                'success' => true,
                'url' => $url
            ]);
        } catch (Exception $e) {
            return response()->json([
                'success' => false,
                'message' => 'Could not generate Google URL',
                'error' => $e->getMessage()
            ], 500);
        }
    }

    public function handleGoogleCallback(Request $request)
    {
        if (!$request->has('code')) {
            return response()->json([
                'success' => false,
                'message' => 'Authorization code missing.'
            ], 400);
        }

        try {
            $socialUser = Socialite::driver('google')->stateless()->user();
            return $this->processSocialUser($socialUser, 'google');
        } catch (Exception $e) {
            return response()->json([
                'success' => false,
                'message' => 'Google callback failed',
                'error' => $e->getMessage()
            ], 400);
        }
    }

    public function handleSocialLogin(Request $request)
    {
        $request->validate([
            'provider' => 'required|string|in:google,facebook',
            'access_token' => 'required|string',
        ]);

        try {
            $provider = $request->provider;
            $socialUser = Socialite::driver($provider)->stateless()->userFromToken($request->access_token);

            return $this->processSocialUser($socialUser, $provider);
        } catch (Exception $e) {
            return response()->json([
                'success' => false,
                'message' => 'Authentication failed',
                'error' => $e->getMessage()
            ], 400);
        }
    }

    protected function processSocialUser($socialUser, $provider)
    {
        if (!$socialUser->getEmail()) {
            return response()->json([
                'success' => false,
                'message' => 'Email not provided by ' . $provider
            ], 422);
        }

        $user = User::updateOrCreate(
            ['email' => $socialUser->getEmail()],
            [
                'name' => $socialUser->getName() ?? 'User',
                'provider_id' => $socialUser->getId(),
                'provider_name' => $provider,
                'password' => Hash::make(Str::random(16)),
            ]
        );

        return $this->generateAuthResponse($user, ucfirst($provider) . ' login successful');
    }

    public function register(Request $request)
    {
        $validator = Validator::make($request->all(), [
            'name' => 'required|string|max:255',
            'email' => 'required|email|unique:users,email',
            'password' => 'required|min:8|confirmed',
        ]);

        if ($validator->fails()) {
            return response()->json(['success' => false, 'errors' => $validator->errors()], 422);
        }

        $user = User::create([
            'name' => $request->name,
            'email' => $request->email,
            'password' => Hash::make($request->password),
        ]);

        return $this->generateAuthResponse($user, 'User registered successfully', 201);
    }

    public function login(Request $request)
    {
        $request->validate([
            'email' => 'required|email',
            'password' => 'required|string',
        ]);

        $user = User::where('email', $request->email)->first();

        if (!$user || !Hash::check($request->password, $user->password)) {
            return response()->json(['success' => false, 'message' => 'Invalid credentials'], 401);
        }

        return $this->generateAuthResponse($user, 'Login successful');
    }

    public function logout(Request $request)
    {
        $request->user()->currentAccessToken()->delete();
        return response()->json(['success' => true, 'message' => 'Logged out successfully']);
    }

    protected function generateAuthResponse($user, $message = null, $status = 200)
    {
        $token = $user->createToken('api_access_token')->plainTextToken;
        
        return response()->json([
            'success' => true,
            'message' => $message,
            'data' => [
                'user' => $user,
                'token' => $token
            ]
        ], $status);
    }
}