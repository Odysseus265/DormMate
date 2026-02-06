# DormMate - Code Explanation

This document explains every file and how each part works. Use this as a reference when showing the project or making changes.

---

## 📁 Project Structure Overview

```
DormMate/
├── main.py           ← Start here! Runs the web server
├── matcher.py        ← The matching algorithm (brain of the app)
├── students.json     ← Student data (the profiles)
├── requirements.txt  ← Python packages needed
├── templates/        ← HTML pages
│   ├── layout.html   ← Base template (header, nav, footer)
│   ├── home.html     ← Landing/home page
│   ├── matches.html  ← Where you see match results
│   ├── settings.html ← Settings page (preview only)
│   └── login.html    ← Login page (preview only)
└── static/
    └── css/
        └── style.css ← All the styling
```

---

## 🐍 Python Files

### `main.py` - The Web Server

This is the entry point. Run `python main.py` to start the app.

```python
from flask import Flask, render_template, request
```
- **Flask**: The web framework that handles HTTP requests
- **render_template**: Loads HTML files from the `templates/` folder
- **request**: Gets data from forms (like which student was selected)

```python
from matcher import MatchingAlgorithm
```
- Imports the matching logic from `matcher.py`

```python
app = Flask(__name__)
```
- Creates the Flask application

#### Routes (URLs)

| Route | Function | What It Does |
|-------|----------|--------------|
| `/` | `home()` | Shows the landing page |
| `/match` | `match()` | Shows the matching page and calculates matches |
| `/settings` | `settings()` | Shows settings page |
| `/login` | `login()` | Shows login page |

#### The `match()` Function - Step by Step

```python
student_profiles = load_student_profiles()
```
1. Loads all students from `students.json`

```python
selected_student_index = int(request.form.get("user_index", -1))
```
2. Gets which student the user selected from the dropdown

```python
for index, other_student_profile in enumerate(student_profiles):
    if index == selected_student_index:
        continue  # Skip yourself
    score, traits, conflicts = MatchingAlgorithm.calculate_compatibility(...)
```
3. Loops through every other student and calculates compatibility

```python
match_results.sort(key=lambda match: match["score"], reverse=True)
match_results = match_results[:10]
```
4. Sorts by score (highest first) and keeps top 10

---

### `matcher.py` - The Matching Algorithm

This is the "brain" that calculates how compatible two students are.

#### How Scoring Works

Total possible points: **110 points**

| Category | Max Points | How It's Calculated |
|----------|------------|---------------------|
| Sleep Schedule | 20 | Same schedule = 20, opposite = 5 |
| Cleanliness | 15 | Closer levels = more points |
| Noise Tolerance | 15 | Closer levels = more points |
| Hobbies | 20 | 5 points per shared hobby |
| Gaming | 15 | 5 points per matching game type |
| Study Habits | 15 | Same style = 15 |
| Looking For | 10 | 3 points per matching goal |

**Final Score** = (total points ÷ 110) × 100%

#### Score Meanings

| Score | Emoji | Meaning |
|-------|-------|---------|
| 85%+ | 💚 | Perfect Match! |
| 70-84% | 💙 | Great Match! |
| 55-69% | 💛 | Good Match |
| 40-54% | 🧡 | Okay Match |
| Below 40% | ❤️ | Risky Match |

#### Key Functions

```python
calculate_compatibility(user_profile, other_profile)
```
- **Input**: Two student profiles (dictionaries)
- **Output**: `(score, matching_traits, conflicts)`
  - `score`: 0-100 percentage
  - `matching_traits`: List of good things they share
  - `conflicts`: List of potential problems

```python
get_compatibility_emoji(score)
```
- **Input**: Score (0-100)
- **Output**: Emoji + text like "💚 Perfect Match!"

---

## 📄 Data File

### `students.json` - Student Profiles

Each student has these fields:

```json
{
  "id": 1,
  "name": "Alex Chen",
  "age": 20,
  "major": "Computer Science",
  "year": "Sophomore",
  "bio": "Night owl coder who loves gaming...",
  "sleep_schedule": "Night Owl",
  "cleanliness": 3,
  "noise_tolerance": 4,
  "hobbies": ["Gaming", "Anime", "Programming"],
  "gaming_preferences": ["FPS", "RPG"],
  "study_habits": "Late Night Cramming",
  "looking_for": ["Roommate", "Gaming Buddy"]
}
```

| Field | Type | Values |
|-------|------|--------|
| `sleep_schedule` | string | "Early Bird", "Night Owl", "Normal", "Varies" |
| `cleanliness` | number | 1 (messy) to 5 (spotless) |
| `noise_tolerance` | number | 1 (needs silence) to 5 (loves noise) |
| `hobbies` | list | Any hobbies |
| `gaming_preferences` | list | "FPS", "RPG", "MOBA", etc. |
| `study_habits` | string | "Morning Study Sessions", "Late Night Cramming", etc. |
| `looking_for` | list | "Roommate", "Study Partner", "Gaming Buddy", etc. |

---

## 🎨 HTML Templates

### `layout.html` - Base Template

This is the "wrapper" for all pages. Contains:
- Header with logo and title
- Navigation menu
- Footer
- The `block content` Jinja tag where each page inserts its content

### `home.html` - Landing Page

- Hero section with tagline
- "Find my matches" button → goes to `/match`
- Feature cards explaining what the app does

### `matches.html` - Match Results Page

Two panels:
1. **Left panel**: Dropdown to pick your profile + "Find My Matches" button
2. **Right panel**: Grid of match cards showing:
   - Name, major, year
   - Compatibility score with progress bar
   - Matching traits (green list)
   - Potential conflicts (collapsible)

### `settings.html` & `login.html`

Preview pages - not fully functional yet. Show what the UI would look like.

---

## 🎨 CSS Styling

### `static/css/style.css`

Key CSS classes:

| Class | What It Styles |
|-------|----------------|
| `.app-shell` | Main container |
| `.top-bar` | Header/navigation |
| `.panel` | White card containers |
| `.primary-btn` | Pink gradient buttons |
| `.match-card` | Individual match result cards |
| `.match-score` | The percentage badge |
| `.pill` | Small tag chips |

---

## 🚀 How to Run

1. **Install Flask**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Start the server**:
   ```bash
   python main.py
   ```

3. **Open browser**: Go to `http://127.0.0.1:5000`

---

## 🔧 How to Customize

### Add More Students

Edit `students.json` and add new entries to the `"students"` array.

### Change Scoring Weights

In `matcher.py`, adjust the `max_score +=` values to weight categories differently.

### Change Colors/Styling

Edit `static/css/style.css`. Key color variables are at the top:
```css
:root {
    --accent: #ff385c;        /* Main pink/red */
    --bg-page: #f7f7f7;       /* Background */
    --text-main: #111827;     /* Main text */
}
```

---

## 📝 For Your Resume

**Project Description:**
> Built DormMate, a full-stack web application that matches college students with compatible roommates based on lifestyle factors. Implemented a weighted scoring algorithm considering sleep schedules, cleanliness, hobbies, and study habits. Built with Python/Flask backend and responsive HTML/CSS frontend.

**Technologies Used:**
- Python 3
- Flask (web framework)
- HTML5 / CSS3
- JSON (data storage)

**Key Features:**
- Multi-factor compatibility algorithm
- Conflict detection and warnings
- Responsive, modern UI
- Clean code architecture (separation of concerns)
