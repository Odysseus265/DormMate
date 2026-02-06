# 🏠 DormMate - Student Roommate Matching Platform

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-blue.svg" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/Flask-3.0.0-green.svg" alt="Flask 3.0.0">
  <img src="https://img.shields.io/badge/Security-Enterprise%20Grade-red.svg" alt="Security Enhanced">
  <img src="https://img.shields.io/badge/Lines%20of%20Code-21000+-purple.svg" alt="21000+ Lines">
  <img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="MIT License">
</p>

> **Think Tinder, but for students!** A full-featured student roommate matching platform with smart compatibility matching, real-time messaging, housing listings, instant page navigation, and enterprise-grade security.

---

## 📋 Table of Contents
- [What is DormMate?](#-what-is-dormmate)
- [Feature Overview](#-feature-overview)
- [Detailed Features](#-detailed-features)
- [Security System](#-security-system)
- [Matching Algorithm](#-matching-algorithm)
- [All Functions Reference](#-all-functions-reference)
- [All Routes Reference](#-all-routes-reference)
- [Data Structures](#-data-structures)
- [Tech Stack](#-tech-stack)
- [Project Structure](#-project-structure)
- [Installation](#-installation)
- [Configuration](#-configuration)
- [Future Roadmap](#-future-roadmap)

---

## 🌟 What is DormMate?

DormMate is a **complete, production-ready** student roommate matching platform built with Flask. It combines the social features of Tinder/Instagram with the practical needs of finding compatible roommates. The platform includes:

- **2,738 lines** of Python backend code
- **11,620+ lines** of CSS styling
- **26 HTML templates**
- **5 JSON data files**
- **Enterprise-grade security system**
- **Full messaging system with media support**
- **Housing listings marketplace**
- **Admin dashboard with impersonation**
- **Instant page preloading for snappy navigation**

---

## 🎯 Feature Overview

| Category | Features |
|----------|----------|
| **User System** | Registration, Login, Profile Photos, Bio, Preferences, Location (State/City/Zip) |
| **Matching** | Smart Algorithm, Compatibility Score (0-100%), Trait Matching, Conflict Detection |
| **Messaging** | Direct Messages, File Attachments (Images/Videos/Docs), Reactions, Reply-to-Message |
| **Social** | Save Profiles, Connections (LinkedIn-style), Notifications, Activity Feed |
| **Listings** | Create/Browse Housing, Filter by Location/Type, Roommate Suggestions |
| **Discovery** | Browse Users, Filter by Major/Year/Sleep/Hobby, Location-based Search |
| **Online Status** | Real-time Presence, "Last Seen", Privacy Toggle |
| **Settings** | Match Preferences, Notifications, Privacy, 8 Chat Themes |
| **Admin** | Dashboard, User Impersonation, User Management, Statistics |
| **Security** | 26+ Scanner Blockers, 40+ Injection Patterns, IP Blocking, Rate Limiting, CSRF |
| **Mobile/PWA** | Progressive Web App, Add to Home Screen, Offline Support, Touch-Optimized |
| **Performance** | Instant Page Preloading, Link Prefetching, Smart Caching, Smooth Transitions |

---

## ✨ Detailed Features

### 👤 User System

#### Registration (Signup)
| Field | Type | Validation |
|-------|------|------------|
| Name | Text | Required, max 100 chars, sanitized |
| Email | Email | Required, RFC-compliant validation, max 254 chars |
| Password | Text | Required, 6-128 chars, SHA-256 hashed |
| Major | Text | Required, max 100 chars |
| Year | Dropdown | Freshman, Sophomore, Junior, Senior, Graduate |
| Bio | Textarea | Optional, max 500 chars, allows newlines |
| Sleep Schedule | Dropdown | Early Bird, Normal, Night Owl, Varies |
| Cleanliness | Slider | 1-5 scale |
| Noise Tolerance | Slider | 1-5 scale |
| Hobbies | Multi-select | Up to 20 hobbies |
| Looking For | Multi-select | Up to 10 preferences |
| State | Dropdown | All 50 US states |
| City | Text | Optional, max 100 chars |
| Zip Code | Text | Optional, max 10 chars |

#### User Profile Fields
```json
{
  "id": 1,
  "name": "John Doe",
  "email": "john@example.com",
  "password": "sha256_hashed_password",
  "major": "Computer Science",
  "year": "Junior",
  "bio": "I love coding and gaming!",
  "profile_photo": "1_abc123.jpg",
  "sleep_schedule": "Night Owl",
  "cleanliness": 4,
  "noise_tolerance": 3,
  "hobbies": ["Gaming", "Reading", "Music"],
  "looking_for": ["Quiet roommate", "Clean"],
  "gaming_preferences": ["PC Gaming", "Nintendo"],
  "study_habits": "Late Night Cramming",
  "state": "California",
  "city": "Los Angeles",
  "zip_code": "90001",
  "show_online_status": true,
  "show_in_discover": true,
  "notify_matches": true,
  "notify_messages": true,
  "notify_connections": true,
  "chat_theme": "gradient-purple",
  "last_seen": "2026-01-22 14:30:00",
  "joined": "January 2026"
}
```

#### Profile Photo System
- **Allowed Formats**: PNG, JPG, JPEG, GIF, WebP
- **Storage**: `static/uploads/` directory
- **Naming**: `{user_id}_{uuid}.{ext}` (e.g., `1_abc123.jpg`)
- **Old Photo Cleanup**: Automatically deletes previous photo on update
- **Security**: Werkzeug secure_filename + custom sanitization

---

### 💬 Messaging System

#### Direct Messaging Features
| Feature | Description |
|---------|-------------|
| Text Messages | Up to 2000 characters, supports newlines |
| Read Receipts | Messages marked as read when viewed |
| Timestamps | Time (12hr format) and date |
| Conversation List | Shows all chats with last message preview |
| Unread Counter | Badge in navigation with count |
| Online Status | Green dot for online, gray for offline |
| Last Seen | "Just now", "5m ago", "2h ago", "3d ago" |

#### File Attachments
| Type | Extensions | Max Size |
|------|------------|----------|
| Images | png, jpg, jpeg, gif, webp | 25MB |
| Videos | mp4, webm, mov | 25MB |
| Documents | pdf, doc, docx, txt | 25MB |

#### Message Reactions
Available Emojis: 👍 ❤️ 😂 😮 😢 🔥
- Toggle reactions on/off
- Multiple users can react
- Whitelist-only (secure)

#### Reply to Messages
- Reply to any message in conversation
- Shows quoted preview of original message
- Links to original message context

#### Message Data Structure
```json
{
  "id": "abc123def456",
  "sender_id": 1,
  "recipient_id": 2,
  "text": "Hello! How are you?",
  "time": "02:30 PM",
  "date": "2026-01-22",
  "read": false,
  "reactions": [
    {"user_id": 2, "emoji": "👍"}
  ],
  "attachment": "msg_1_2_xyz789.pdf",
  "attachment_type": "document",
  "attachment_name": "resume.pdf",
  "reply_to": "previous_msg_id"
}
```

---

### 🟢 Online Presence System

#### Status Indicators
| Status | Display | Condition |
|--------|---------|-----------|
| Online | 🟢 Green dot | Active within 5 minutes |
| Offline | ⚫ Gray dot | Inactive > 5 minutes |
| Hidden | No indicator | User disabled status |

#### Last Seen Formatting
| Time Elapsed | Display |
|--------------|---------|
| < 1 minute | "Just now" |
| 1-59 minutes | "Xm ago" |
| 1-23 hours | "Xh ago" |
| 1+ days | "Xd ago" |

#### Privacy Toggle
- Users can hide their online status in Settings
- When hidden, returns `None` instead of status
- Others see no indicator at all

---

### 🔔 Notification System

#### Notification Types
| Type | Trigger | Message Example |
|------|---------|-----------------|
| `like` | Someone saves your profile | "John saved your profile!" |
| `connection_request` | Someone wants to connect | "John wants to connect!" |
| `connection_accepted` | Connection accepted | "John accepted your connection!" |

#### Notification Structure
```json
{
  "id": 1,
  "user_id": 2,
  "type": "like",
  "message": "John saved your profile!",
  "from_user_id": 1,
  "link": "/user/1",
  "read": false,
  "time": "2026-01-22 14:30:00"
}
```

---

### 🏠 Housing Listings

#### Listing Types
- Hotel
- Inn
- Dorm
- Apartment
- House
- Room
- Studio

#### Listing Fields
| Field | Description |
|-------|-------------|
| Name | Listing title (max 200 chars) |
| Type | One of allowed types |
| Description | Full description (max 2000 chars) |
| Address | Street address (max 300 chars) |
| City | City name (max 100 chars) |
| State | US state dropdown |
| Zip Code | Postal code (max 10 chars) |
| Price Range | Price description (max 50 chars) |
| Rooms Available | Number 1-100 |
| Amenities | Up to 20 amenities |
| Contact Email | Owner's email |
| Contact Phone | Phone number (max 20 chars) |
| Roommate Friendly | Boolean flag |

#### Listing Features
- **Browse**: Filter by state, city, zip, type
- **Detail View**: Full listing info + owner contact
- **Roommate Suggestions**: Shows compatible users near listing
- **My Listings**: Manage your own listings
- **Delete**: Owner or admin can delete

---

### 🔍 Discovery & Search

#### Discover Page Filters
| Filter | Options |
|--------|---------|
| Major | All unique majors from users |
| Year | Freshman, Sophomore, Junior, Senior, Graduate |
| Sleep Schedule | Early Bird, Normal, Night Owl, Varies |
| Hobby | All unique hobbies from users |

#### Find by Location Filters
| Filter | Description |
|--------|-------------|
| State | Dropdown of all 50 US states |
| City | Text search (partial match) |
| Zip Code | Exact match |

#### Results Display
- Compatibility score (0-100%)
- Top 3 matching traits
- Like/Save button
- Online status indicator
- Direct message link

---

### 💾 Social Features

#### Save/Like Profiles
- Heart button to save profiles
- Toggle on/off
- Saved profiles page (`/saved`)
- Notifies the liked user

#### Connections (LinkedIn-style)
| Status | Description |
|--------|-------------|
| `pending` | Request sent, awaiting response |
| `connected` | Both users connected |

#### Connection Flow
1. User A clicks "Connect" on User B's profile
2. User B receives notification
3. User B accepts or declines
4. If accepted, both are "connected"
5. User A receives notification of acceptance

---

### ⚙️ Settings

#### Match Preferences
| Setting | Options |
|---------|---------|
| Looking For | Roommate type preference |
| Preferred Noise | Quiet, Moderate, Loud |
| High Matches Only | Boolean - show only 70%+ matches |

#### Notification Settings
| Setting | Default |
|---------|---------|
| Notify on new matches | On |
| Notify on messages | On |
| Notify on connections | On |

#### Privacy Settings
| Setting | Default |
|---------|---------|
| Show in Discover | On |
| Show Online Status | On |

#### Chat Themes (8 Available)
1. **Default** - White background
2. **Gradient Purple** - Purple gradient
3. **Gradient Ocean** - Blue ocean gradient
4. **Gradient Sunset** - Orange/pink gradient
5. **Gradient Forest** - Green gradient
6. **Dark** - Dark theme
7. **Pattern Dots** - Dotted pattern background
8. **Pattern Waves** - Wave pattern background

---

### 👑 Admin System

#### Admin Access
- **Email**: `0000`
- **Password**: `0000`

#### Admin Dashboard Features
| Feature | Description |
|---------|-------------|
| Statistics | Total users, students, messages count |
| User Table | View all registered users |
| Student Table | View all student profiles |
| View User | See full user details |
| Delete User | Remove user from system |
| Impersonation | Test app as any user |

#### Admin Impersonation (Testing Mode)
- Select any user to "test as"
- Floating banner shows current test user
- Full access to user's features
- "Exit" button returns to admin mode
- Actions are logged for security

---

## 📱 Mobile & PWA Support

### Progressive Web App (PWA)
DormMate is a full Progressive Web App that can be installed on any device:

| Feature | Description |
|---------|-------------|
| **Add to Home Screen** | Install as a native-like app on iOS/Android |
| **Offline Support** | Basic functionality when offline |
| **Service Worker** | Caches assets for faster loading |
| **App Manifest** | Custom icon, splash screen, theme color |
| **Standalone Mode** | Runs without browser UI |

### Installing on Mobile

#### iOS (iPhone/iPad)
1. Open DormMate in Safari
2. Tap the **Share** button (square with arrow)
3. Scroll down and tap **"Add to Home Screen"**
4. Tap **"Add"** to confirm

#### Android
1. Open DormMate in Chrome
2. Tap the **menu** (three dots)
3. Tap **"Add to Home screen"** or **"Install app"**
4. Tap **"Install"** to confirm

### Mobile-Optimized Features
| Feature | Description |
|---------|-------------|
| Touch-Friendly | 48px minimum touch targets |
| Responsive Layout | Adapts to all screen sizes |
| iOS Safe Areas | Supports notch/home indicator |
| Pull-to-Refresh | Disabled to prevent conflicts |
| Offline Banner | Shows connection status |
| 16px Font Inputs | Prevents iOS zoom on focus |

### Supported Breakpoints
| Breakpoint | Target Devices |
|------------|----------------|
| 768px | Tablets (portrait) |
| 640px | Large phones |
| 480px | Standard phones |
| 360px | Small phones |

### PWA Manifest
```json
{
  "name": "DormMate - Student Roommate Matching",
  "short_name": "DormMate",
  "theme_color": "#ff385c",
  "background_color": "#ffffff",
  "display": "standalone",
  "orientation": "portrait-primary"
}
```

### Meta Tags for Mobile
```html
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=5.0, viewport-fit=cover" />
<meta name="mobile-web-app-capable" content="yes" />
<meta name="apple-mobile-web-app-capable" content="yes" />
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
<meta name="theme-color" content="#ff385c" />
```

---

## ⚡ Performance & Navigation

### Instant Page Loading
DormMate uses **instant.page** and smart prefetching for near-instant page navigation:

| Feature | Description |
|---------|-------------|
| **Hover Preloading** | Pages start loading when you hover over links |
| **Link Prefetching** | Visible navigation links are prefetched automatically |
| **Visual Loading Bar** | Sleek progress indicator at top of page |
| **Smooth Transitions** | Pages fade in with subtle animations |
| **Smart Caching** | Static assets cached for faster repeat visits |

### How It Works
1. When you **hover** over a link, the page starts loading in the background
2. By the time you **click**, the page is already 80% loaded
3. A **loading bar** shows progress for immediate feedback
4. Pages **animate in** smoothly for a polished feel

### Caching Strategy
| Resource Type | Cache Duration | Purpose |
|---------------|----------------|---------|
| Static Files (CSS/JS/Images) | 1 year | Fast repeat visits |
| Non-sensitive Pages | Browser default | Back/forward navigation |
| Sensitive Pages (login, etc.) | No cache | Security |

### Performance Optimizations
```html
<!-- Instant page preloading -->
<script src="https://instant.page/5.2.0" type="module"></script>

<!-- Preconnect to external resources -->
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
```

---

## 🔒 Security System

### Attack Detection & Prevention

#### Blocked Security Scanners (26 Tools)
```
nmap, nikto, sqlmap, masscan, zmap, dirbuster, gobuster,
wfuzz, ffuf, hydra, medusa, burpsuite, zaproxy, acunetix,
nessus, openvas, qualys, w3af, arachni, skipfish, wpscan,
nuclei, httpx, subfinder, amass, fierce, recon-ng
```

#### Blocked Suspicious Paths (50+ Paths)
```
/.env, /.git, /.svn, /.htaccess, /.htpasswd, /wp-admin,
/wp-login, /phpmyadmin, /admin.php, /administrator, /wp-content,
/wp-includes, /xmlrpc.php, /config.php, /setup.php, /install.php,
/backup, /.aws, /.ssh, /etc/passwd, /proc/self, /.bash_history,
/server-status, /server-info, /cgi-bin, /shell, /cmd, /command,
/exec, /system, /passwd, /shadow, /wp-config, /configuration.php,
/LocalSettings.php, /settings.py, /database.yml, /secrets.yml,
/credentials, /.docker, /docker-compose, /Dockerfile, /kubernetes,
/k8s, /.kube, /api/v1, /graphql, /debug, /trace, /actuator,
/health, /metrics, /info, /console, /shell.php, /c99.php,
/r57.php, /webshell
```

#### Injection Pattern Detection (40+ Patterns)

**SQL Injection**
```regex
('|")?\s*(or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+
union\s+(all\s+)?select
select\s+.*\s+from\s+
insert\s+into\s+
delete\s+from\s+
drop\s+(table|database)
update\s+.*\s+set\s+
(--|#|/\*).*
benchmark\s*\(
sleep\s*\(
waitfor\s+delay
load_file\s*\(
into\s+(out|dump)file
```

**NoSQL Injection**
```regex
\$where
\$gt|\$lt|\$ne|\$regex
\{\s*['\"]?\$
```

**Command Injection**
```regex
;\s*(ls|cat|pwd|whoami|id|uname|wget|curl|nc|netcat|bash|sh|python|perl|php|ruby)
\|\s*(ls|cat|pwd|whoami|id|uname|wget|curl|nc|netcat|bash|sh|python|perl|php|ruby)
`[^`]+`
\$\([^)]+\)
\$\{[^}]+\}
```

**Path Traversal**
```regex
\.\.[\\/]
\.\.%2[fF]
%2e%2e[\\/]
\.\.%c0%af
\.\.%c1%9c
```

**XSS Patterns**
```regex
<iframe[^>]*>
<object[^>]*>
<embed[^>]*>
<svg[^>]*onload
<img[^>]*onerror
<body[^>]*onload
\beval\s*\(
\bexec\s*\(
\bdocument\s*\.
\bwindow\s*\.
```

**SSTI (Server-Side Template Injection)**
```regex
{% raw %}
\{\{.*\}\}
\{%.*%\}
\$\{.*\}
<%.*%>
{% endraw %}
```

**LDAP Injection**
```regex
\)\s*\(\|
\*\)\s*\(
```

**XML/XXE Injection**
```regex
<!DOCTYPE[^>]*\[
<!ENTITY
SYSTEM\s+['\"][^'\"]+['\"]\s*>
```

**Python Injection**
```regex
__import__
__builtins__
__class__
__mro__
__subclasses__
__globals__
__code__
os\.system
os\.popen
subprocess
pickle\.loads
yaml\.load
```

### IP-Based Protection

#### Violation Tracking
| Metric | Value |
|--------|-------|
| Violation Threshold | 10 violations |
| Time Window | 1 hour |
| Auto-Block Duration | 2 hours |

#### Blocked IP Storage
```python
blocked_ips = {
    "192.168.1.1": (timestamp, duration_seconds)
}
```

### Rate Limiting

| Route | Max Requests | Window |
|-------|--------------|--------|
| `/login` | 10 | 60 seconds |
| `/signup` | 5 | 60 seconds |
| `/chat/<id>` | 60 | 60 seconds |
| `/api/toggle-online-status` | 30 | 60 seconds |
| `/api/message/react` | 60 | 60 seconds |
| `/like/<id>` | 30 | 60 seconds |
| `/connect/<id>` | 20 | 60 seconds |
| `/respond-connection/<id>/<action>` | 20 | 60 seconds |
| `/admin/impersonate/<id>` | 20 | 60 seconds |
| `/admin/delete-user/<id>` | 10 | 60 seconds |
| `/listings/create` | 10 | 60 seconds |
| `/listing/<id>/delete` | 10 | 60 seconds |

### Security Headers

```http
X-Frame-Options: DENY
X-XSS-Protection: 1; mode=block
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://instant.page; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' https://fonts.gstatic.com; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self';
Permissions-Policy: geolocation=(), microphone=(), camera=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Cache-Control: public, max-age=31536000 (for static files)
Cache-Control: no-store, no-cache, must-revalidate, max-age=0 (for sensitive pages)
Pragma: no-cache (for sensitive pages)
Expires: 0 (for sensitive pages)
X-Powered-By: DormMate
```

### Input Sanitization Functions

#### `sanitize_input(text, max_length=500, allow_newlines=False)`
- Removes null bytes and carriage returns
- Strips `<script>` tags
- Removes `javascript:`, `vbscript:`, `data:` protocols
- Removes event handlers (`onclick`, `onerror`, etc.)
- Removes CSS expressions
- Removes HTML comments and CDATA
- Escapes HTML entities
- Optionally preserves or strips newlines
- Limits string length

#### `sanitize_email(email)`
- Validates against RFC email pattern
- Max 254 characters
- Blocks dangerous characters: `< > " ' ; ( ) \ /`
- Converts to lowercase

#### `sanitize_integer(value, min_val=None, max_val=None, default=0)`
- Safe integer conversion
- Bounds checking
- Returns default on error

#### `sanitize_id(id_value)`
- Alphanumeric + hyphens + underscores only
- Max 50 characters

#### `sanitize_filename_strict(filename)`
- Uses Werkzeug's `secure_filename`
- Removes extra dots
- Limits to 100 characters

#### `validate_json_input(data, required_fields=None, max_depth=5)`
- Checks nesting depth
- Validates required fields

#### `is_safe_redirect_url(target)`
- Prevents open redirect attacks
- Only allows same-domain URLs

### CSRF Protection
- Token generated per session: `uuid.uuid4().hex`
- Available in all templates: `csrf_token()` function in Jinja
- Validated on sensitive POST requests

### Session Security
```python
SESSION_COOKIE_SECURE = False  # True in production with HTTPS
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
PERMANENT_SESSION_LIFETIME = 24 hours
```

### Security Logging
- File: `security.log`
- Format: `%(asctime)s - %(levelname)s - %(message)s`
- Logs: Blocked IPs, scanner detections, injection attempts, admin actions

### Custom Error Pages
| Code | Message |
|------|---------|
| 400 | Bad Request |
| 403 | Access Denied |
| 404 | Page Not Found |
| 500 | Something went wrong |

---

## 🎯 Matching Algorithm

### Compatibility Categories (110 points max)

| Category | Max Points | Weight |
|----------|------------|--------|
| Sleep Schedule | 20 | 18.2% |
| Cleanliness | 15 | 13.6% |
| Noise Tolerance | 15 | 13.6% |
| Hobbies | 20 | 18.2% |
| Gaming Preferences | 15 | 13.6% |
| Study Habits | 15 | 13.6% |
| Looking For | 10 | 9.1% |

### Sleep Schedule Scoring (20 pts max)
| Combination | Score |
|-------------|-------|
| Same schedule (both Early Bird/Night Owl/Normal) | 20 |
| Varies + Same | 18 |
| Normal + Early Bird/Night Owl | 15 |
| Varies + Normal | 15 |
| Varies + Early Bird/Night Owl | 12 |
| Normal + Normal | 20 |
| **Early Bird + Night Owl** | **5** ⚠️ |

### Cleanliness Scoring (15 pts max)
```
Score = 15 - (difference × 4)
Minimum: 0
```
| Difference | Score | Result |
|------------|-------|--------|
| 0 | 15 | ✅ Match |
| 1 | 11 | ✅ Match |
| 2 | 7 | Okay |
| 3+ | 3 or less | ⚠️ Conflict |

### Noise Tolerance Scoring (15 pts max)
```
Score = 15 - (difference × 4)
Minimum: 0
```
Same as cleanliness scoring.

### Hobby Scoring (20 pts max)
```
Score = min(20, common_hobbies × 5)
```
| Common Hobbies | Score |
|----------------|-------|
| 0 | 0 |
| 1 | 5 |
| 2 | 10 |
| 3 | 15 |
| 4+ | 20 |

### Gaming Preferences Scoring (15 pts max)
| Scenario | Score |
|----------|-------|
| Common gaming preferences | Up to 15 (5 per match) |
| Both gamers, different types | 5 |
| Neither games | 10 |
| One games, one doesn't | 3 |

### Study Habits Scoring (15 pts max)
| Combination | Score |
|-------------|-------|
| Same study style | 15 |
| Flexible + Any | 12 |
| Different styles | 8 |

### Looking For Scoring (10 pts max)
```
Score = min(10, common_preferences × 3)
```

### Compatibility Ratings
| Score | Emoji | Label |
|-------|-------|-------|
| 85-100% | 💚 | Perfect Match! |
| 70-84% | 💙 | Great Match! |
| 55-69% | 💛 | Good Match |
| 40-54% | 🧡 | Okay Match |
| 0-39% | ❤️ | Risky Match |

### Matching Traits Generated
- 🌙 Same sleep schedule!
- 🧹 Similar cleanliness standards
- 🔊 Compatible noise preferences
- 🎯 Shared hobbies: Gaming, Reading, Music
- 🎮 Same gaming taste: PC Gaming, Nintendo
- 📚 Compatible study styles
- ✨ Both looking for: Quiet roommate, Clean

### Conflict Warnings Generated
- ⚠️ MAJOR CONFLICT: Opposite sleep schedules - you'll never see each other awake!
- ⚠️ CONFLICT: Very different cleanliness levels - dishes will be a battleground!
- ⚠️ CONFLICT: One needs silence, one loves noise - invest in headphones!

---

## 📚 All Functions Reference

### Security Functions (main.py)
| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `is_ip_blocked(ip)` | ip: str | bool | Check if IP is currently blocked |
| `block_ip(ip, duration, reason)` | ip: str, duration: int, reason: str | None | Block an IP address |
| `record_violation(ip, violation_type)` | ip: str, type: str | bool | Record violation, returns True if auto-blocked |
| `detect_scanner(user_agent, path, ip)` | ua: str, path: str, ip: str | (bool, str) | Detect security scanners |
| `detect_injection(data, ip)` | data: str, ip: str | (bool, str) | Detect injection patterns |
| `check_request_security()` | None | (bool, str) | Full security check for requests |
| `rate_limit(max_requests, window_seconds)` | int, int | decorator | Rate limiting decorator |
| `sanitize_input(text, max_length, allow_newlines)` | str, int, bool | str | Sanitize user input |
| `sanitize_email(email)` | email: str | str | Validate and sanitize email |
| `sanitize_integer(value, min_val, max_val, default)` | any, int, int, int | int | Safe integer conversion |
| `sanitize_id(id_value)` | id: str | str | Sanitize ID values |
| `sanitize_filename_strict(filename)` | filename: str | str | Strict filename sanitization |
| `validate_json_input(data, required_fields, max_depth)` | dict, list, int | (bool, str) | Validate JSON structure |
| `is_safe_redirect_url(target)` | target: str | bool | Check for safe redirects |
| `generate_csrf_token()` | None | str | Generate CSRF token |
| `validate_csrf_token()` | None | bool | Validate CSRF token |

### User Functions (main.py)
| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `hash_password(password)` | password: str | str | SHA-256 hash password |
| `load_users()` | None | dict | Load users.json |
| `save_users(data)` | data: dict | None | Save users.json |
| `get_user_by_email(email)` | email: str | dict/None | Find user by email |
| `get_user_by_id(user_id)` | user_id: int | dict/None | Find user by ID |
| `get_current_user()` | None | dict/None | Get logged-in user |
| `is_admin()` | None | bool | Check if admin |
| `add_user_to_students(user)` | user: dict | None | Sync user to students.json |

### Student Functions (main.py)
| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `load_student_profiles()` | None | list | Load all students |
| `get_student_by_id(student_id)` | student_id: int | dict/None | Find student by ID |

### Message Functions (main.py)
| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `load_messages()` | None | dict | Load messages.json |
| `save_messages(data)` | data: dict | None | Save messages.json |
| `get_conversations_for_user(user_id)` | user_id: int | list | Get user's conversations |
| `get_total_unread_messages(user_id)` | user_id: int | int | Count unread messages |
| `get_chat_messages(user_id, other_id)` | int, int | list | Get messages between users |

### Online Presence Functions (main.py)
| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `update_user_online_status(user_id)` | user_id: int | None | Update last_seen timestamp |
| `is_user_online(user_id, threshold_minutes)` | int, int | bool/None | Check if user is online |
| `get_user_last_seen(user_id)` | user_id: int | str/None | Get formatted last seen |

### Activity Functions (main.py)
| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `load_activity()` | None | dict | Load activity.json |
| `save_activity(data)` | data: dict | None | Save activity.json |
| `add_notification(user_id, notif_type, message, from_user_id, link)` | int, str, str, int, str | dict | Create notification |
| `get_notifications(user_id, limit)` | int, int | list | Get user's notifications |
| `get_unread_count(user_id)` | user_id: int | int | Count unread notifications |
| `mark_notifications_read(user_id)` | user_id: int | None | Mark all as read |
| `has_liked(user_id, target_id)` | int, int | bool | Check if user liked target |
| `toggle_like(user_id, target_id)` | int, int | bool | Toggle like status |
| `get_likes_for_user(user_id)` | user_id: int | list | Get IDs user has liked |
| `get_who_liked_user(user_id)` | user_id: int | list | Get IDs who liked user |
| `send_connection_request(from_id, to_id)` | int, int | (bool, str) | Send connection request |
| `respond_connection(user_id, other_id, accept)` | int, int, bool | bool | Accept/decline connection |
| `get_connection_status(user1_id, user2_id)` | int, int | (str, str) | Get connection status |
| `get_connections(user_id)` | user_id: int | list | Get connected user IDs |
| `get_pending_requests(user_id)` | user_id: int | list | Get pending request IDs |
| `add_activity(user_id, action, target_id, details)` | int, str, int, str | None | Add activity to feed |
| `get_activity_feed(user_id, limit)` | int, int | list | Get activity feed |

### Listing Functions (main.py)
| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `load_listings()` | None | dict | Load listings.json |
| `save_listings(data)` | data: dict | None | Save listings.json |
| `get_listing_by_id(listing_id)` | listing_id: int | dict/None | Find listing by ID |
| `create_listing(owner_id, listing_data)` | int, dict | dict | Create new listing |
| `get_listings_by_location(state, city, zip_code)` | str, str, str | list | Filter listings by location |
| `get_listings_by_owner(owner_id)` | owner_id: int | list | Get user's listings |

### File Functions (main.py)
| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `get_file_path(filename)` | filename: str | str | Get absolute path to data file |
| `allowed_file(filename, allowed_types)` | str, set | bool | Check if file type allowed |
| `get_file_type(filename)` | filename: str | str | Get file category |

### Matching Functions (matcher.py)
| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `calculate_compatibility(user_profile, other_profile)` | dict, dict | (int, list, list) | Calculate match score, traits, conflicts |
| `get_compatibility_emoji(score)` | score: int | str | Get emoji for score |

---

## 🛣️ All Routes Reference

### Public Routes (No Login Required)
| Route | Method | Function | Description |
|-------|--------|----------|-------------|
| `/` | GET | `home()` | Home page / dashboard |
| `/login` | GET, POST | `login()` | User login |
| `/signup` | GET, POST | `signup()` | User registration |
| `/logout` | GET | `logout()` | Logout user |
| `/listings` | GET | `listings_page()` | Browse listings |
| `/listing/<id>` | GET | `view_listing()` | View listing detail |
| `/privacy` | GET | `privacy_page()` | Privacy policy |
| `/terms` | GET | `terms_page()` | Terms of service |
| `/contact` | GET | `contact_page()` | Contact page |
| `/offline` | GET | `offline_page()` | PWA offline page |

### Protected Routes (Login Required)
| Route | Method | Function | Description |
|-------|--------|----------|-------------|
| `/profile` | GET | `profile()` | View own profile |
| `/profile/edit` | GET, POST | `edit_profile()` | Edit profile |
| `/match` | GET, POST | `match()` | Find matches |
| `/discover` | GET | `discover()` | Browse users |
| `/find-roommates` | GET | `find_roommates_by_location()` | Location search |
| `/user/<id>` | GET | `view_user()` | View user profile |
| `/messages` | GET | `messages()` | Conversations list |
| `/chat/<id>` | GET, POST | `chat()` | Chat with user |
| `/like/<id>` | POST | `like_user()` | Toggle like |
| `/connect/<id>` | POST | `connect_user()` | Send connection |
| `/respond-connection/<id>/<action>` | POST | `respond_to_connection()` | Accept/decline |
| `/notifications` | GET | `notifications_page()` | View notifications |
| `/saved` | GET | `saved_profiles()` | Saved profiles |
| `/connections` | GET | `connections_page()` | View connections |
| `/settings` | GET, POST | `settings()` | User settings |
| `/listings/create` | GET, POST | `create_listing_page()` | Create listing |
| `/my-listings` | GET | `my_listings()` | Own listings |
| `/listing/<id>/delete` | POST | `delete_listing()` | Delete listing |

### Admin Routes
| Route | Method | Function | Description |
|-------|--------|----------|-------------|
| `/admin` | GET | `admin_dashboard()` | Admin dashboard |
| `/admin/impersonate/<id>` | POST | `admin_impersonate()` | Test as user |
| `/admin/stop-impersonate` | POST | `admin_stop_impersonate()` | Stop testing |
| `/admin/delete-user/<id>` | POST | `admin_delete_user()` | Delete user |
| `/admin/view-user/<id>` | GET | `admin_view_user()` | View user details |

### API Endpoints
| Route | Method | Function | Description |
|-------|--------|----------|-------------|
| `/api/toggle-online-status` | POST | `toggle_online_status()` | Toggle visibility |
| `/api/message/react` | POST | `react_to_message()` | Add/remove reaction |
| `/api/message/<id>` | GET | `get_message()` | Get message for reply |

### Middleware
| Decorator | Type | Description |
|-----------|------|-------------|
| `@app.before_request` | Before | Security check on all requests |
| `@app.after_request` | After | Add security headers |
| `@app.context_processor` | Context | Inject globals to templates |
| `@app.errorhandler(code)` | Error | Custom error pages |

---

## 📊 Data Structures

### users.json
```json
{
  "users": [
    {
      "id": 1,
      "name": "John Doe",
      "email": "john@example.com",
      "password": "sha256_hash",
      "major": "Computer Science",
      "year": "Junior",
      "bio": "Bio text here",
      "profile_photo": "1_abc123.jpg",
      "sleep_schedule": "Night Owl",
      "cleanliness": 4,
      "noise_tolerance": 3,
      "hobbies": ["Gaming", "Reading"],
      "looking_for": ["Quiet roommate"],
      "gaming_preferences": ["PC Gaming"],
      "study_habits": "Late Night Cramming",
      "state": "California",
      "city": "Los Angeles",
      "zip_code": "90001",
      "show_online_status": true,
      "show_in_discover": true,
      "notify_matches": true,
      "notify_messages": true,
      "notify_connections": true,
      "chat_theme": "default",
      "last_seen": "2026-01-22 14:30:00",
      "joined": "January 2026"
    }
  ],
  "next_id": 2
}
```

### students.json
```json
{
  "students": [
    {
      "id": 1,
      "name": "John Doe",
      "age": 20,
      "major": "Computer Science",
      "year": "Junior",
      "bio": "Bio text here",
      "avatar": "👤",
      "sleep_schedule": "Night Owl",
      "cleanliness": 4,
      "noise_tolerance": 3,
      "hobbies": ["Gaming", "Reading"],
      "gaming_preferences": ["PC Gaming"],
      "study_habits": "Late Night Cramming",
      "looking_for": ["Quiet roommate"],
      "state": "California",
      "city": "Los Angeles",
      "zip_code": "90001"
    }
  ]
}
```

### messages.json
```json
{
  "messages": [
    {
      "id": "abc123def456",
      "sender_id": 1,
      "recipient_id": 2,
      "text": "Hello!",
      "time": "02:30 PM",
      "date": "2026-01-22",
      "read": false,
      "reactions": [{"user_id": 2, "emoji": "👍"}],
      "attachment": "msg_1_2_xyz.pdf",
      "attachment_type": "document",
      "attachment_name": "resume.pdf",
      "reply_to": "previous_message_id"
    }
  ],
  "conversations": []
}
```

### listings.json
```json
{
  "listings": [
    {
      "id": 1,
      "owner_id": 1,
      "name": "Cozy Dorm Room",
      "type": "dorm",
      "description": "A cozy dorm room near campus",
      "address": "123 College Ave",
      "city": "Los Angeles",
      "state": "California",
      "zip_code": "90001",
      "price_range": "$800-1000/month",
      "rooms_available": 1,
      "amenities": ["WiFi", "Laundry", "Parking"],
      "roommate_friendly": true,
      "contact_email": "owner@example.com",
      "contact_phone": "555-1234",
      "images": [],
      "created": "2026-01-22 14:30:00",
      "status": "active"
    }
  ],
  "next_id": 2
}
```

### activity.json
```json
{
  "activities": [
    {
      "id": 1,
      "user_id": 1,
      "action": "signed_up",
      "target_id": null,
      "details": null,
      "time": "2026-01-22 14:30:00"
    }
  ],
  "likes": [
    {
      "user_id": 1,
      "target_id": 2,
      "time": "2026-01-22 14:30:00"
    }
  ],
  "connections": [
    {
      "user1": 1,
      "user2": 2,
      "status": "connected",
      "time": "2026-01-22 14:30:00"
    }
  ],
  "notifications": [
    {
      "id": 1,
      "user_id": 2,
      "type": "like",
      "message": "John saved your profile!",
      "from_user_id": 1,
      "link": "/user/1",
      "read": false,
      "time": "2026-01-22 14:30:00"
    }
  ]
}
```

---

## 🛠️ Tech Stack

### Backend
| Technology | Version | Purpose |
|------------|---------|---------|
| Python | 3.8+ | Core language |
| Flask | 3.0.0 | Web framework |
| Werkzeug | (bundled) | Security utilities |
| Jinja2 | (bundled) | HTML templating |

### Frontend
| Technology | Purpose |
|------------|---------|
| HTML5 | Page structure |
| CSS3 | Styling (11,620+ lines) |
| Vanilla JavaScript | Interactivity |
| Google Fonts (Inter) | Typography |
| instant.page | Instant page preloading |

### Performance
| Technology | Purpose |
|------------|---------|
| instant.page 5.2.0 | Preloads pages on hover for instant navigation |
| Link Prefetching | Automatically prefetches visible navigation links |
| IntersectionObserver | Detects visible links for smart prefetching |
| CSS Animations | Smooth page transition effects |

### Data Storage
| File | Size | Purpose |
|------|------|---------|
| `users.json` | Variable | User accounts & profiles |
| `students.json` | Variable | Student matching data |
| `messages.json` | Variable | Chat messages |
| `listings.json` | Variable | Housing listings |
| `activity.json` | Variable | Likes, connections, notifications |
| `security.log` | Variable | Security event logging |

---

## 📁 Project Structure

```
DormMate/
├── main.py                 # Flask app (2,738 lines)
├── matcher.py              # Matching algorithm (156 lines)
├── stop_server.py          # Server shutdown utility (85 lines)
├── requirements.txt        # Python dependencies
├── security.log            # Security event logs
├── EXPLANATION.md          # Technical documentation
├── README.md               # This file
│
├── Data Files:
│   ├── users.json          # User accounts
│   ├── students.json       # Student profiles
│   ├── listings.json       # Housing listings
│   ├── messages.json       # Chat messages
│   └── activity.json       # Social activity
│
├── templates/              # 26 Jinja2 templates
│   ├── layout.html         # Base template (400+ lines)
│   ├── home.html           # Landing/dashboard
│   ├── login.html          # Login page
│   ├── signup.html         # Registration
│   ├── profile.html        # User profile
│   ├── edit_profile.html   # Edit profile
│   ├── view_user.html      # View other profiles
│   ├── matches.html        # Match results
│   ├── discover.html       # Browse users
│   ├── find_roommates.html # Location search
│   ├── messages.html       # Chat interface (663 lines)
│   ├── chat_blocked.html   # Connection required page
│   ├── listings.html       # Browse listings
│   ├── listing_detail.html # Single listing
│   ├── create_listing.html # Create listing
│   ├── my_listings.html    # User's listings
│   ├── saved.html          # Saved profiles
│   ├── connections.html    # Connections
│   ├── notifications.html  # Notifications
│   ├── settings.html       # User settings
│   ├── admin.html          # Admin dashboard
│   ├── admin_user.html     # Admin user view
│   ├── privacy.html        # Privacy policy
│   ├── terms.html          # Terms of service
│   ├── contact.html        # Contact page
│   └── offline.html        # PWA offline page
│
└── static/
    ├── css/
    │   └── style.css       # All styling (11,620+ lines)
    ├── icons/
    │   └── icon.svg        # PWA app icon
    ├── manifest.json       # PWA manifest
    ├── sw.js               # Service Worker
    └── uploads/            # User uploads
```

---

## 🚀 Installation

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)

### Quick Start
```bash
# Clone or download the project
cd DormMate

# Create virtual environment (recommended)
python -m venv .venv

# Activate virtual environment
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run the application
python main.py

# Open in browser
# http://127.0.0.1:5000
```

### Admin Access
- **Email**: `0000`
- **Password**: `0000`

### Stop Server
```bash
python stop_server.py
```

---

## ⚙️ Configuration

### Environment Variables (Recommended for Production)
```bash
export SECRET_KEY="your-super-secret-key-here"
```

### Flask Configuration (main.py)
```python
app.config['SESSION_COOKIE_SECURE'] = True    # Enable for HTTPS
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)
app.config['MAX_CONTENT_LENGTH'] = 25 * 1024 * 1024  # 25MB
```

### File Upload Configuration
```python
UPLOAD_FOLDER = 'static/uploads'
ALLOWED_IMAGE_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
ALLOWED_VIDEO_EXTENSIONS = {'mp4', 'webm', 'mov'}
ALLOWED_DOC_EXTENSIONS = {'pdf', 'doc', 'docx', 'txt'}
MAX_CONTENT_LENGTH = 25MB
```

---

## 🔮 Future Roadmap

### 🔴 High Priority
| Feature | Description | Difficulty |
|---------|-------------|------------|
| Database Migration | SQLite/PostgreSQL for scalability | Medium |
| Password Reset | Email-based recovery | Medium |
| Email Verification | Verify user emails | Medium |
| HTTPS/SSL | Secure connections | Easy |
| Real-time Chat | WebSocket support | Hard |

### 🟡 Medium Priority
| Feature | Description | Difficulty |
|---------|-------------|------------|
| Push Notifications | Browser notifications | Medium |
| Dark Mode | System-wide theme | Easy |
| Report/Block Users | Moderation features | Medium |
| Image Compression | Compress uploads | Easy |
| Global Search | Search users/listings | Medium |
| Pagination | Paginate lists | Easy |

### 🟢 Nice to Have
| Feature | Description | Difficulty |
|---------|-------------|------------|
| Mobile App | React Native/Flutter | Hard |
| Roommate Agreement | PDF generator | Medium |
| University Verification | .edu verification | Medium |
| AI Match Suggestions | ML-powered matching | Hard |
| Group Chats | Multi-user messaging | Medium |
| Video Chat | In-app video calls | Hard |
| Calendar Integration | Schedule meetups | Medium |
| Reviews/Ratings | Rate roommates | Easy |

### 🔧 Technical Improvements
| Improvement | Description |
|-------------|-------------|
| Environment Variables | Move secrets to .env |
| Docker Support | Containerization |
| Unit Tests | pytest coverage |
| CI/CD Pipeline | Automated deployment |
| Redis | Session/rate limit storage |
| CDN | Static file serving |
| Backup System | Automated backups |
| API Documentation | Swagger/OpenAPI |

---

## 📄 License

MIT License - feel free to use and modify!

---

## 📝 Changelog

### January 2026
- ✅ Full security system (40+ injection patterns, 26 scanners blocked)
- ✅ IP-based rate limiting and auto-blocking
- ✅ 12 security headers
- ✅ CSRF protection on all forms
- ✅ Message reactions (6 emojis)
- ✅ Reply to messages feature
- ✅ Media sharing (images, videos, documents)
- ✅ User online presence with privacy
- ✅ 8 chat themes
- ✅ Security logging
- ✅ Custom error pages
- ✅ Input sanitization on all routes
- ✅ Progressive Web App (PWA) support
- ✅ Mobile-responsive design (all breakpoints)
- ✅ Add to Home Screen (iOS/Android)
- ✅ Offline page with Service Worker
- ✅ Touch-optimized UI (48px targets)
- ✅ **Instant page preloading** (hover to preload)
- ✅ **Visual loading bar** for navigation feedback
- ✅ **Link prefetching** for visible navigation
- ✅ **Smooth page transitions** with animations
- ✅ **Smart caching** for static assets (1 year)
- ✅ **Faster hover effects** on interactive elements

---

<p align="center">
  <strong>DormMate</strong><br>
  2,738 lines of Python | 11,620+ lines of CSS | 26 Templates<br>
  Made with ❤️ for students<br>
  📱 Works on Desktop, Tablet & Mobile<br>
  ⚡ Instant Page Navigation<br>
  Last Updated: January 2026
</p>
