"""Core matching logic shared by the DormMate web app.

This file intentionally contains only the compatibility engine so the
Flask app can import it without pulling in the old Tkinter GUI code.
"""

from typing import Dict, List, Tuple


class MatchingAlgorithm:
    """Simple but effective matching algorithm for student compatibility."""

    @staticmethod
    def calculate_compatibility(
        user_profile: Dict, other_profile: Dict
    ) -> Tuple[int, List[str], List[str]]:
        """Calculate compatibility score between two profiles.

        Returns: (score, matching_traits, conflict_warnings)
        """

        score = 0
        max_score = 0
        matching_traits: List[str] = []
        conflicts: List[str] = []

        # Sleep Schedule Matching (20 points max)
        max_score += 20
        sleep_compatibility = {
            ("Early Bird", "Early Bird"): 20,
            ("Night Owl", "Night Owl"): 20,
            ("Normal", "Normal"): 20,
            ("Normal", "Early Bird"): 15,
            ("Normal", "Night Owl"): 15,
            ("Early Bird", "Normal"): 15,
            ("Night Owl", "Normal"): 15,
            ("Varies", "Early Bird"): 12,
            ("Varies", "Night Owl"): 12,
            ("Varies", "Normal"): 15,
            ("Varies", "Varies"): 18,
            ("Early Bird", "Varies"): 12,
            ("Night Owl", "Varies"): 12,
            ("Normal", "Varies"): 15,
            ("Early Bird", "Night Owl"): 5,
            ("Night Owl", "Early Bird"): 5,
        }
        sleep_key = (
            user_profile.get("sleep_schedule", "Normal"),
            other_profile.get("sleep_schedule", "Normal"),
        )
        sleep_score = sleep_compatibility.get(sleep_key, 10)
        score += sleep_score

        if sleep_score >= 18:
            matching_traits.append("🌙 Same sleep schedule!")
        elif sleep_score <= 5:
            conflicts.append(
                "⚠️ MAJOR CONFLICT: Opposite sleep schedules - you'll never see each other awake!"
            )

        # Cleanliness Compatibility (15 points max)
        max_score += 15
        clean_diff = abs(
            user_profile.get("cleanliness", 3)
            - other_profile.get("cleanliness", 3)
        )
        clean_score = max(0, 15 - (clean_diff * 4))
        score += clean_score

        if clean_diff <= 1:
            matching_traits.append("🧹 Similar cleanliness standards")
        elif clean_diff >= 3:
            conflicts.append(
                "⚠️ CONFLICT: Very different cleanliness levels - dishes will be a battleground!"
            )

        # Noise Tolerance (15 points max)
        max_score += 15
        noise_diff = abs(
            user_profile.get("noise_tolerance", 3)
            - other_profile.get("noise_tolerance", 3)
        )
        noise_score = max(0, 15 - (noise_diff * 4))
        score += noise_score

        if noise_diff <= 1:
            matching_traits.append("🔊 Compatible noise preferences")
        elif noise_diff >= 3:
            conflicts.append(
                "⚠️ CONFLICT: One needs silence, one loves noise - invest in headphones!"
            )

        # Hobby Matching (20 points max)
        max_score += 20
        user_hobbies = set(user_profile.get("hobbies", []))
        other_hobbies = set(other_profile.get("hobbies", []))
        common_hobbies = user_hobbies & other_hobbies
        hobby_score = min(20, len(common_hobbies) * 5)
        score += hobby_score

        if common_hobbies:
            matching_traits.append(
                f"🎯 Shared hobbies: {', '.join(list(common_hobbies)[:3])}"
            )

        # Gaming Preferences (15 points max)
        max_score += 15
        user_gaming = set(user_profile.get("gaming_preferences", []))
        other_gaming = set(other_profile.get("gaming_preferences", []))
        common_gaming = user_gaming & other_gaming

        if user_gaming and other_gaming:
            gaming_score = min(15, len(common_gaming) * 5)
            if not common_gaming and user_gaming and other_gaming:
                gaming_score = 5  # Both gamers but different types
        elif not user_gaming and not other_gaming:
            gaming_score = 10  # Neither games
        else:
            gaming_score = 3  # One games, one doesn't
        score += gaming_score

        if common_gaming:
            matching_traits.append(
                f"🎮 Same gaming taste: {', '.join(list(common_gaming)[:2])}"
            )

        # Study Habits (15 points max)
        max_score += 15
        study_compatibility = {
            ("Morning Study Sessions", "Morning Study Sessions"): 15,
            ("Late Night Cramming", "Late Night Cramming"): 15,
            ("Library Focused", "Library Focused"): 15,
            ("Group Study", "Group Study"): 15,
            ("Flexible", "Flexible"): 12,
            ("Flexible", "Morning Study Sessions"): 12,
            ("Flexible", "Late Night Cramming"): 12,
            ("Flexible", "Library Focused"): 12,
            ("Flexible", "Group Study"): 12,
        }
        study_key = (
            user_profile.get("study_habits", "Flexible"),
            other_profile.get("study_habits", "Flexible"),
        )
        study_score = study_compatibility.get(
            study_key, study_compatibility.get((study_key[1], study_key[0]), 8)
        )
        score += study_score

        if study_score >= 12:
            matching_traits.append("📚 Compatible study styles")

        # Looking For Match Bonus (10 points)
        max_score += 10
        user_looking = set(user_profile.get("looking_for", []))
        other_looking = set(other_profile.get("looking_for", []))
        common_looking = user_looking & other_looking
        looking_score = min(10, len(common_looking) * 3)
        score += looking_score

        if common_looking:
            matching_traits.append(
                f"✨ Both looking for: {', '.join(list(common_looking)[:2])}"
            )

        # Calculate percentage
        percentage = int((score / max_score) * 100) if max_score else 0

        return percentage, matching_traits, conflicts

    @staticmethod
    def get_compatibility_emoji(score: int) -> str:
        """Get emoji based on compatibility score."""

        if score >= 85:
            return "💚 Perfect Match!"
        if score >= 70:
            return "💙 Great Match!"
        if score >= 55:
            return "💛 Good Match"
        if score >= 40:
            return "🧡 Okay Match"
        return "❤️ Risky Match"
