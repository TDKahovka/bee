<?php
/**
 * API для создания предложения цены (ставки) в торговой сессии
 * POST /api/bids
 */

session_start();
require_once __DIR__ . '/../../vendor/autoload.php';

use App\Core\Database;
use App\Core\Security;
use App\Core\AntiBotMiddleware;
use App\Core\SlidingWindowRateLimiter;
use App\Core\LoggerSingleton;
use App\Modules\User\Services\UserService;

header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');

// ------------------------------------------------------------------
// 1. Обработка ошибок подключения к Redis
// ------------------------------------------------------------------
try {
    $rateLimiter = new SlidingWindowRateLimiter();
} catch (Exception $e) {
    LoggerSingleton::get()->error('Redis unavailable', ['error' => $e->getMessage()]);
    http_response_code(503);
    echo json_encode(['success' => false, 'error' => 'Технічні проблеми, спробуйте пізніше']);
    exit;
}

// ------------------------------------------------------------------
// 2. Проверка метода и авторизации
// ------------------------------------------------------------------
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Method not allowed']);
    exit;
}

$userId = $_SESSION['user_id'] ?? 0;
if (!$userId) {
    http_response_code(401);
    echo json_encode(['success' => false, 'error' => 'Unauthorized']);
    exit;
}

// ------------------------------------------------------------------
// 3. Парсинг и валидация входных данных
// ------------------------------------------------------------------
$input = json_decode(file_get_contents('php://input'), true);
if (!$input) {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Invalid JSON']);
    exit;
}

$csrfToken = $input['csrf_token'] ?? '';
$security = new Security();
if (!$security->validateCsrfToken($csrfToken)) {
    http_response_code(403);
    echo json_encode(['success' => false, 'error' => 'Invalid CSRF token']);
    exit;
}

$listingId = (int)($input['listing_id'] ?? 0);
$amount = (float)($input['amount'] ?? 0);
$rawFingerprint = $input['fingerprint'] ?? ($_SERVER['HTTP_X_DEVICE_FINGERPRINT'] ?? '');

if (!$listingId || $amount <= 0) {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'listing_id and positive amount required']);
    exit;
}

// ------------------------------------------------------------------
// 4. Вспомогательные функции
// ------------------------------------------------------------------
function getRealIp(): string {
    $headers = ['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'REMOTE_ADDR'];
    foreach ($headers as $header) {
        if (!empty($_SERVER[$header])) {
            $ips = explode(',', $_SERVER[$header]);
            $ip = trim($ips[0]);
            if (filter_var($ip, FILTER_VALIDATE_IP)) return $ip;
        }
    }
    return '0.0.0.0';
}

function logBidAttempt(int $userId, int $listingId, float $amount, string $result, string $ip, ?string $error = null): void {
    LoggerSingleton::get()->info('Bid attempt', [
        'user_id' => $userId,
        'listing_id' => $listingId,
        'amount' => $amount,
        'result' => $result,
        'error' => $error,
        'ip' => $ip,
        'timestamp' => date('c')
    ]);
}

$db = Database::getInstance();
$userService = new UserService();
$ip = getRealIp();

// ------------------------------------------------------------------
// 5. Проверка пользователя (бан, теплота)
// ------------------------------------------------------------------
$user = $userService->getUserById($userId);
if (!$user) {
    http_response_code(404);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, 'User not found');
    echo json_encode(['success' => false, 'error' => 'User not found']);
    exit;
}
if (is_object($user)) $user = (array) $user;
if (($user['role'] ?? '') === 'banned') {
    http_response_code(403);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, 'User banned');
    echo json_encode(['success' => false, 'error' => 'Ваш аккаунт заблоковано']);
    exit;
}

$antiBot = new AntiBotMiddleware();
if (!$antiBot->isWarmAccount($user)) {
    http_response_code(403);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, 'Account not warm');
    echo json_encode(['success' => false, 'error' => 'Аккаунт повинен бути старшим 7 днів, мати активне оголошення та заповнений профіль']);
    exit;
}

// ------------------------------------------------------------------
// 6. Премиум-статус
// ------------------------------------------------------------------
$stmt = $db->getPdo()->prepare("SELECT expires_at FROM user_premium_status WHERE user_id = ? AND expires_at > NOW()");
$stmt->execute([$userId]);
$isPremium = (bool)$stmt->fetch();

// ------------------------------------------------------------------
// 7. Получение аукциона (с владельцем)
// ------------------------------------------------------------------
$stmt = $db->getPdo()->prepare("
    SELECT user_id, current_bid, end_time, min_step, max_bid
    FROM auctions
    WHERE listing_id = ? AND end_time > NOW() AND status = 'active'
");
$stmt->execute([$listingId]);
$auction = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$auction) {
    http_response_code(400);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, 'Auction not active');
    echo json_encode(['success' => false, 'error' => 'Торгова сесія не активна або завершена']);
    exit;
}
if ((int)$auction['user_id'] === $userId) {
    http_response_code(403);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, 'Bidding on own lot');
    echo json_encode(['success' => false, 'error' => 'Ви не можете робити ставки на свій лот']);
    exit;
}

// ------------------------------------------------------------------
// 8. Расчёт минимального и максимального шага
// ------------------------------------------------------------------
$stepCalculator = new \App\Core\BidStepCalculator();
$minStep = $stepCalculator->getStep($auction['current_bid']);
$minAllowed = $auction['current_bid'] + $minStep;

if ($amount < $minAllowed) {
    http_response_code(400);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, 'Amount too low');
    echo json_encode([
        'success' => false,
        'error' => "Мінімальна наступна ставка – {$minAllowed} грн (крок {$minStep} грн)",
        'min_allowed' => $minAllowed
    ]);
    exit;
}

$maxAllowed = !empty($auction['max_bid']) ? (float)$auction['max_bid'] : $auction['current_bid'] * 10;
if ($amount > $maxAllowed) {
    http_response_code(400);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, 'Amount exceeds max allowed');
    echo json_encode(['success' => false, 'error' => "Максимальна допустима ставка – {$maxAllowed} грн"]);
    exit;
}
if (!empty($auction['max_bid']) && $auction['max_bid'] < $minAllowed) {
    http_response_code(400);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, 'Max bid less than min step');
    echo json_encode(['success' => false, 'error' => 'Неможливо зробити ставку: максимальна межа нижче мінімального кроку']);
    exit;
}

// ------------------------------------------------------------------
// 9. Rate Limiting (атомарный allow)
// ------------------------------------------------------------------
$globalInterval = $isPremium ? 2 : 6;
$globalResult = $rateLimiter->allow('bid_global', $userId, 1, $globalInterval);
if (!$globalResult['allowed']) {
    http_response_code(429);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, 'Rate limit global');
    echo json_encode(['success' => false, 'error' => 'Занадто часто. Зачекайте кілька секунд']);
    exit;
}

$dailyLimit = $isPremium ? 1000 : 10;
$dailyKey = 'bid_daily_' . date('Y-m-d');
$dailyResult = $rateLimiter->allow($dailyKey, $userId, $dailyLimit, 86400);
if (!$dailyResult['allowed']) {
    http_response_code(429);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, 'Daily limit exceeded');
    echo json_encode(['success' => false, 'error' => 'Добовий ліміт пропозицій вичерпано']);
    exit;
}

$lotLimit = $isPremium ? 50 : 15;
$lotKey = "bid_lot_{$listingId}";
$lotResult = $rateLimiter->allow($lotKey, $userId, $lotLimit, 86400);
if (!$lotResult['allowed']) {
    http_response_code(429);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, 'Lot limit exceeded');
    echo json_encode(['success' => false, 'error' => 'Ліміт пропозицій на цей лот вичерпано']);
    exit;
}

// ------------------------------------------------------------------
// 10. Fingerprint (безопасно)
// ------------------------------------------------------------------
$rawFingerprint = substr($rawFingerprint, 0, 512);
$fingerprint = preg_replace('/[^a-f0-9]/', '', $rawFingerprint);
$fingerprint = substr($fingerprint, 0, 64);
if (!$fingerprint) {
    $fingerprint = hash('sha256', $ip . ($_SERVER['HTTP_USER_AGENT'] ?? ''));
}

// ------------------------------------------------------------------
// 11. Вызов SQL-функции place_bid
// ------------------------------------------------------------------
$sql = "SELECT * FROM place_bid(:listing_id, :user_id, :amount, :ip, :fingerprint, :is_premium)";
$stmt = $db->getPdo()->prepare($sql);
$stmt->execute([
    ':listing_id' => $listingId,
    ':user_id' => $userId,
    ':amount' => $amount,
    ':ip' => $ip,
    ':fingerprint' => $fingerprint,
    ':is_premium' => $isPremium
]);
$result = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$result || empty($result['success'])) {
    $errorMsg = $result['message'] ?? 'Unknown error';
    http_response_code(400);
    logBidAttempt($userId, $listingId, $amount, 'error', $ip, $errorMsg);
    echo json_encode(['success' => false, 'error' => $errorMsg]);
    exit;
}

// ------------------------------------------------------------------
// 12. Успех: формирование ответа
// ------------------------------------------------------------------
$newEndTime = $result['new_end_time'] ?? $auction['end_time'];
if ($newEndTime === null) $newEndTime = $auction['end_time'];

$newCsrfToken = $security->generateCsrfToken();
logBidAttempt($userId, $listingId, $amount, 'success', $ip);

echo json_encode([
    'success' => true,
    'new_price' => (float)$result['new_price'],
    'new_end_time' => $newEndTime,
    'message' => $result['message'],
    'remaining_bids_today' => max(0, $dailyResult['remaining']),
    'remaining_bids_on_lot' => max(0, $lotResult['remaining']),
    'is_premium' => $isPremium,
    'csrf_token' => $newCsrfToken
]);
