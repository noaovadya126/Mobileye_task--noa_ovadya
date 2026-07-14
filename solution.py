import json  # ייבוא ספרייה לעבודה עם קבצי JSON (קריאה/פיענוח)
import re  # ייבוא ספרייה לביטויים רגולריים (זיהוי תבניות בשורות)
from collections import Counter, defaultdict  # Counter = סופר הופעות; defaultdict = מילון עם ערך ברירת מחדל
from typing import Dict, List, Optional, Set, Tuple  # טיפוסים לתיעוד: מילון, רשימה, אופציונלי, קבוצה, זוג


# מיפוי: ערך FPS של פרוטוקול → כמה פעמים ההודעות שלו אמורות להופיע בסשן אחד
FPS_TO_EXPECTED_FREQUENCY = {
    36: 164,  # אם fps=36, מצפים ל־164 הופעות
    18: 84,   # אם fps=18, מצפים ל־84 הופעות
    9: 48,    # אם fps=9, מצפים ל־48 הופעות
    1: 1,     # אם fps=1, מצפים להופעה אחת בלבד
}

# תבנית לפורמט הלוג האמיתי: [מספר] חותמת־זמן, אות, 0xID, N bytes, נתוני HEX...
LOG_LINE_RE = re.compile(  # קומפילציה של הביטוי הרגולרי לביצועים טובים יותר
    r"\[\d+\]\s+\d+,\s+\w+,\s+(0x[0-9a-fA-F]+),\s+(\d+)\s+bytes,\s+(.+)$"  # קבוצה1=ID, קבוצה2=גודל, קבוצה3=תוכן
)

# תבנית חלופית לפי תיאור המשימה: Protocol_ID | Size | Hex
PIPE_LINE_RE = re.compile(  # קומפילציה של התבנית החלופית
    r"^(0x[0-9a-fA-F]+|\d+)\s*\|\s*(\d+)\s*\|\s*(.+)$"  # קבוצה1=ID (hex או מספר), קבוצה2=גודל, קבוצה3=תוכן
)


def normalize_protocol_id(raw_id: str, id_type: str = "hex") -> str:
    """מנרמל מזהה פרוטוקול למחרוזת hex קטנה כמו '0x69'."""
    raw_id = raw_id.strip()  # מסיר רווחים מתחילת/סוף המחרוזת
    if id_type == "dec":  # אם לפי ה־JSON המזהה דצימלי
        value = int(raw_id, 10)  # ממיר את המחרוזת למספר בבסיס 10
    elif raw_id.lower().startswith("0x"):  # אם המחרוזת כבר מתחילה ב־0x (hex)
        value = int(raw_id, 16)  # ממיר את המחרוזת למספר בבסיס 16
    else:  # אחרת מניחים שזה מספר דצימלי בלי קידומת
        value = int(raw_id, 10)  # ממיר בבסיס 10
    return f"0x{value:x}"  # מחזיר מחרוזת אחידה בפורמט 0x + hex באותיות קטנות


def hex_data_byte_count(hex_data: str) -> int:
    compact = hex_data.replace(" ", "").strip()  # מסיר רווחים כדי לקבל רצף hex רציף
    return len(compact) // 2  # כל 2 תווי hex = בית אחד, לכן חולקים ב־2


def parse_message_line(line: str) -> Optional[Tuple[str, int, str]]:
    line = line.strip()  # מסיר רווחים/שורה חדשה מהשורה
    if not line:  # אם השורה ריקה אחרי הניקוי
        return None  # אין מה לפרסר — מחזירים None

    match = LOG_LINE_RE.match(line) or PIPE_LINE_RE.match(line)  # מנסה קודם פורמט לוג, ואם לא — פורמט צינור
    if not match:  # אם אף תבנית לא התאימה
        return None  # השורה לא מזוהה כהודעה תקינה

    protocol_id = normalize_protocol_id(match.group(1))  # שולף את ה־ID מהקבוצה הראשונה ומנרמל ל־0x...
    expected_size = int(match.group(2))  # שולף את הגודל הצפוי מהקבוצה השנייה וממיר למספר שלם
    hex_data = match.group(3).strip()  # שולף את תוכן ההודעה (HEX) מהקבוצה השלישית ומנקה רווחים בקצוות
    return protocol_id, expected_size, hex_data  # מחזיר שלישייה: מזהה, גודל צפוי, תוכן hex


class Solution:  # המחלקה הראשית שעונה על שאלות q1–q6
    def __init__(self, data_file_path: str, protocol_json_path: str):
        self.data_file_path = data_file_path  # שומר את נתיב קובץ ה־data.txt
        self.protocol_json_path = protocol_json_path  # שומר את נתיב קובץ ה־protocol.json
        self._messages: List[Tuple[str, int, str]] = []  # רשימת כל ההודעות שפורסרו: (id, גודל, תוכן)
        self._protocols_meta: Dict[str, dict] = {}  # מילון: מזהה פרוטוקול → מטא־דאטה (fps, dynamic_size)
        self._protocols_by_version: Dict[str, dict] = {}  # מילון: שם גרסה → מידע על הפרוטוקולים שלה
        self._version_name: Optional[str] = None  # שם הגרסה של הסשן (ימולא בטעינה)
        self._load()  # טוען ומעבד את שני הקבצים מיד עם יצירת האובייקט

    def _load(self) -> None:
        with open(self.protocol_json_path, "r", encoding="utf-8") as f:  # פותח את קובץ ה־JSON לקריאה בקידוד utf-8
            protocol_data = json.load(f)  # טוען את כל תוכן ה־JSON למילון פייתון

        self._protocols_by_version = protocol_data["protocols_by_version"]  # שומר את מיפוי הגרסאות → רשימות פרוטוקולים
        self._protocols_meta = {  # בונה מילון מטא־דאטה עם מפתחות מנורמלים
            normalize_protocol_id(pid): meta  # מפתח = ID מנורמל; ערך = האובייקט עם fps ו־dynamic_size
            for pid, meta in protocol_data["protocols"].items()  # עובר על כל הפרוטוקולים בסעיף protocols
        }

        with open(self.data_file_path, "r", encoding="utf-8") as f:  # פותח את קובץ ה־data לקריאה
            for line in f:  # עובר שורה־שורה על הקובץ
                parsed = parse_message_line(line)  # מנסה לפרסר את השורה להודעה
                if parsed is not None:  # אם הפרסור הצליח
                    self._messages.append(parsed)  # מוסיף את ההודעה לרשימה הפנימית

        if self._messages:  # אם נמצאה לפחות הודעה אחת
            first_hex = self._messages[0][2]  # לוקח את תוכן ה־hex של ההודעה הראשונה (אינדקס 2 בשלישייה)
            self._version_name = bytes.fromhex(  # ממיר מחרוזת hex לרצף בתים
                first_hex.replace(" ", "")  # מסיר רווחים מה־hex לפני ההמרה
            ).decode("ascii")  # מפענח את הבתים כטקסט ASCII → שם הגרסה (למשל Version1)

    def _version_protocol_ids(self) -> Set[str]:
        version_info = self._protocols_by_version[self._version_name]  # שולף את רשומת הגרסה לפי שם הגרסה שזוהה
        id_type = version_info.get("id_type", "hex")  # קורא את סוג ה־ID (hex/dec); ברירת מחדל hex אם חסר
        return {  # מחזיר קבוצת מזהים מנורמלים של כל הפרוטוקולים הרלוונטיים לגרסה
            normalize_protocol_id(pid, id_type=id_type)  # מנרמל כל ID לפי id_type של הגרסה
            for pid in version_info["protocols"]  # עובר על רשימת הפרוטוקולים של הגרסה
        }

    def _protocol_ids_in_data(self) -> Set[str]:
        return {protocol_id for protocol_id, _, _ in self._messages}  # קבוצת כל ה־IDs שמופיעים בהודעות (מתעלם מגודל ותוכן)

    def _sorted_ids(self, protocol_ids) -> List[str]:
        return sorted(protocol_ids, key=lambda x: int(x, 16))  # ממיין לפי הערך המספרי של ה־hex (לא לפי סדר אלפביתי של המחרוזת)

    # שאלה 1: מה שם הגרסה שבה השתמש הסשן?
    def q1(self) -> str:
        return self._version_name  # מחזיר את שם הגרסה שחולץ בהודעה הראשונה

    # שאלה 2: אילו פרוטוקולים מופיעים בסשן עם תדירות שגויה לעומת הצפוי לפי FPS?
    def q2(self) -> List[str]:
        counts = Counter(protocol_id for protocol_id, _, _ in self._messages)  # סופר כמה פעמים כל protocol_id מופיע
        mismatched = []  # רשימה שתכיל את ה־IDs עם תדירות לא תואמת
        for protocol_id, actual_count in counts.items():  # עובר על כל פרוטוקול וכמות ההופעות שלו בפועל
            meta = self._protocols_meta.get(protocol_id)  # מנסה לשלוף מטא־דאטה של הפרוטוקול מה־JSON
            if meta is None:  # אם אין מטא־דאטה לפרוטוקול הזה
                continue  # מדלגים — אין ממה להשוות FPS
            expected = FPS_TO_EXPECTED_FREQUENCY.get(meta["fps"])  # ממפה את ה־fps לתדירות הצפויה לפי הטבלה
            if expected is not None and actual_count != expected:  # אם יש תדירות צפויה והיא שונה מהמציאות
                mismatched.append(protocol_id)  # מוסיף את הפרוטוקול לרשימת הלא־תואמים
        return self._sorted_ids(mismatched)  # מחזיר את הרשימה ממוינת לפי ערך ה־ID

    # שאלה 3: אילו פרוטוקולים רלוונטיים לגרסה אבל חסרים בקובץ ה־data?
    def q3(self) -> List[str]:
        missing = self._version_protocol_ids() - self._protocol_ids_in_data()  # הפרש קבוצות: רלוונטיים פחות אלה שב־data
        return self._sorted_ids(missing)  # מחזיר את החסרים ממוינים

    # שאלה 4: אילו פרוטוקולים מופיעים ב־data אבל לא רשומים כרלוונטיים לגרסה?
    def q4(self) -> List[str]:
        extra = self._protocol_ids_in_data() - self._version_protocol_ids()  # הפרש קבוצות: שב־data פחות הרלוונטיים
        return self._sorted_ids(extra)  # מחזיר את העודפים ממוינים

    # שאלה 5: אילו פרוטוקולים יש להם לפחות הודעה אחת עם אי־התאמה בין גודל צפוי לגודל תוכן בפועל?
    def q5(self) -> List[str]:
        mismatched = {  # בונה קבוצה של פרוטוקולים עם לפחות הודעה אחת בעייתית
            protocol_id  # שומר רק את ה־ID (לא את כל ההודעה)
            for protocol_id, expected_size, hex_data in self._messages  # עובר על כל ההודעות
            if hex_data_byte_count(hex_data) != expected_size  # בודק אם מספר הבתים בתוכן ≠ הגודל שהוצהר
        }
        return self._sorted_ids(mismatched)  # מחזיר את ה־IDs הבעייתיים ממוינים

    # שאלה 6: אילו פרוטוקולים מסומנים כ־dynamic_size=false אבל מופיעים עם גדלים צפויים לא עקביים ב־data?
    def q6(self) -> List[str]:
        expected_sizes: Dict[str, Set[int]] = defaultdict(set)  # לכל פרוטוקול — קבוצת ערכי הגודל הצפוי שנראו
        for protocol_id, expected_size, _ in self._messages:  # עובר על כל ההודעות (מתעלם מהתוכן)
            meta = self._protocols_meta.get(protocol_id)  # שולף מטא־דאטה של הפרוטוקול
            if meta is None or meta.get("dynamic_size", True):  # מדלג אם אין מטא־דאטה או אם הגודל דינמי (True)
                continue  # פרוטוקולים דינמיים מותרים עם גדלים משתנים
            expected_sizes[protocol_id].add(expected_size)  # מוסיף את הגודל הצפוי של ההודעה לקבוצה של הפרוטוקול

        inconsistent = [  # בונה רשימת פרוטוקולים לא עקביים
            protocol_id  # לוקח את ה־ID
            for protocol_id, sizes in expected_sizes.items()  # עובר על כל פרוטוקול והגדלים שנאספו לו
            if len(sizes) > 1  # אם יש יותר מערך גודל אחד — זה לא עקבי לפרוטוקול קבוע
        ]
        return self._sorted_ids(inconsistent)  # מחזיר את הלא־עקביים ממוינים


if __name__ == "__main__":  # רץ רק כשמריצים את הקובץ ישירות (לא כשמייבאים אותו כמודול)
    solution = Solution("data.txt", "protocol.json")  # יוצר מופע של Solution עם הנתיבים המקומיים
    print("Q1:", solution.q1())  # מדפיס את תשובת שאלה 1 (שם הגרסה)
    print("Q2:", solution.q2())  # מדפיס את תשובת שאלה 2 (תדירויות שגויות)
    print("Q3:", solution.q3())  # מדפיס את תשובת שאלה 3 (חסרים)
    print("Q4:", solution.q4())  # מדפיס את תשובת שאלה 4 (עודפים)
    print("Q5:", solution.q5())  # מדפיס את תשובת שאלה 5 (אי־התאמת גודל)
    print("Q6:", solution.q6())  # מדפיס את תשובת שאלה 6 (גדלים לא עקביים)
