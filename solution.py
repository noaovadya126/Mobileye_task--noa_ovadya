import json
import re  #  (זיהוי תבניות בשורות)
from collections import Counter, defaultdict  
from typing import Dict, List, Optional, Set, Tuple  

#copied from the table in the task
FPS_TO_EXPECTED_FREQUENCY = {
    36: 164,  
    18: 84,   
    9: 48,    
    1: 1,     
}

LOG_LINE_RE = re.compile(  
    r"\[\d+\]\s+\d+,\s+\w+,\s+(0x[0-9a-fA-F]+),\s+(\d+)\s+bytes,\s+(.+)$"  
)

#תבנית חלופית לפי תיאור המשימה: Protocol_ID | Size | Hex
PIPE_LINE_RE = re.compile( 
    r"^(0x[0-9a-fA-F]+|\d+)\s*\|\s*(\d+)\s*\|\s*(.+)$"  
)

#המרה של המזהה למחרוזת hex
def normalize_protocol_id(raw_id: str, id_type: str = "hex") -> str:
    raw_id = raw_id.strip()  
    if id_type == "dec":  
        value = int(raw_id, 10)  # ממיר את המחרוזת למספר בבסיס 10
    elif raw_id.lower().startswith("0x"): 
        value = int(raw_id, 16)  # ממיר את המחרוזת למספר בבסיס 16
    else:  #כנראה דצימלי
        value = int(raw_id, 10)  # ממיר בבסיס 10
    return f"0x{value:x}"  

#חישוב מספר הבתים 
def hex_data_byte_count(hex_data: str) -> int:
    compact = hex_data.replace(" ", "").strip()  
    return len(compact) // 2  # כל 2 תווי hex = בית אחד, לכן חולקים ב־2

#פירוס השורה להודעה 
def parse_message_line(line: str) -> Optional[Tuple[str, int, str]]:
    line = line.strip()  
    if not line:  
        return None  # אין מה לפרסר  מחזירים None

    # מציאת סוג השורה 
    match = LOG_LINE_RE.match(line) or PIPE_LINE_RE.match(line) 
    if not match:  # אם אף תבנית לא התאימה
        return None  
#
    protocol_id = normalize_protocol_id(match.group(1))  
    expected_size = int(match.group(2)) 

    hex_data = match.group(3).strip()  
    return protocol_id, expected_size, hex_data  


class Solution:  
    def __init__(self, data_file_path: str, protocol_json_path: str):
        self.data_file_path = data_file_path  
        self.protocol_json_path = protocol_json_path  
        self._messages: List[Tuple[str, int, str]] = []  # רשימת כל ההודעות שפורסרו: (id, גודל, תוכן)
        self._protocols_meta: Dict[str, dict] = {}  # מילון: מזהה פרוטוקול → מטא־דאטה (fps, dynamic_size)
        self._protocols_by_version: Dict[str, dict] = {}  # מילון: שם גרסה → מידע על הפרוטוקולים שלה
        self._version_name: Optional[str] = None  # שם הגרסה של הסשן (ימולא בטעינה)
        self._load()  # טעינת הקבצים

    def _load(self) -> None:
        with open(self.protocol_json_path, "r", encoding="utf-8") as f:  
            protocol_data = json.load(f)  

        self._protocols_by_version = protocol_data["protocols_by_version"]  
        self._protocols_meta = {  
            normalize_protocol_id(pid): meta  
            for pid, meta in protocol_data["protocols"].items() 
        }

#טעינת ההודעות מהקובץ data.txt
        with open(self.data_file_path, "r", encoding="utf-8") as f: 
            for line in f: 
                parsed = parse_message_line(line)  
                if parsed is not None: 
                    self._messages.append(parsed)  # מוסיף את ההודעה לרשימה הפנימית

        if self._messages:  # אם נמצאה לפחות הודעה אחת
            first_hex = self._messages[0][2]  
            self._version_name = bytes.fromhex(  
                first_hex.replace(" ", "")  
            ).decode("ascii")  
#שם הגרסה
    def _version_protocol_ids(self) -> Set[str]:
        version_info = self._protocols_by_version[self._version_name]  # שולף את רשומת הגרסה לפי שם הגרסה שזוהה
        id_type = version_info.get("id_type", "hex")  # קורא את סוג ה־ID (hex/dec); ברירת מחדל hex אם חסר
        return {  # מחזיר קבוצת מזהים מנורמלים של כל הפרוטוקולים הרלוונטיים לגרסה
            normalize_protocol_id(pid, id_type=id_type)  # מנרמל כל ID לפי id_type של הגרסה
            for pid in version_info["protocols"]  # עובר על רשימת הפרוטוקולים של הגרסה
        }
#קבוצת כל ה־IDs שמופיעים בהודעות
    def _protocol_ids_in_data(self) -> Set[str]:
        return {protocol_id for protocol_id, _, _ in self._messages}  

    def _sorted_ids(self, protocol_ids) -> List[str]:
        return sorted(protocol_ids, key=lambda x: int(x, 16))  # ממיין לפי הערך המספרי של ה־hex (לא לפי סדר אלפביתי של המחרוזת)

    def q1(self) -> str:
        return self._version_name  

    def q2(self) -> List[str]:
        #סופר כמה פעמים כל protocol_id מופיע
        counts = Counter(protocol_id for protocol_id, _, _ in self._messages)  
        mismatched = []  #החוסר התאמות
        for protocol_id, actual_count in counts.items():  
            meta = self._protocols_meta.get(protocol_id)  
            if meta is None:  #אין מטא־דאטה לפרוטוקול הזה
                continue  
            expected = FPS_TO_EXPECTED_FREQUENCY.get(meta["fps"])  
            if expected is not None and actual_count != expected:  # יש תדירות צפויה והיא שונה מהמציאות
                mismatched.append(protocol_id)  
        return self._sorted_ids(mismatched)  

    def q3(self) -> List[str]:
        missing = self._version_protocol_ids() - self._protocol_ids_in_data()  # הפרש קבוצות: רלוונטיים פחות אלה שב־data
        return self._sorted_ids(missing)  # מחזיר את החסרים ממוינים

    def q4(self) -> List[str]:
        extra = self._protocol_ids_in_data() - self._version_protocol_ids()  # הפרש קבוצות: שב־data פחות הרלוונטיים
        return self._sorted_ids(extra)  # מחזיר את העודפים ממוינים

    def q5(self) -> List[str]:
        #SET כדי לא כפילויות
        mismatched = {  
            protocol_id  
            for protocol_id, expected_size, hex_data in self._messages  # עובר על כל ההודעות
            if hex_data_byte_count(hex_data) != expected_size  # בודק אם מספר הבתים בתוכן ≠ הגודל שהוצהר
        }
        return self._sorted_ids(mismatched)  # מחזיר את ה־IDs הבעייתיים ממוינים

    #פרוטוקולים עם גדלים צפויים לא עקביים ב־data
    def q6(self) -> List[str]:
        expected_sizes: Dict[str, Set[int]] = defaultdict(set)  
        for protocol_id, expected_size, _ in self._messages:  # עובר על כל ההודעות (מתעלם מהתוכן)
            meta = self._protocols_meta.get(protocol_id)  
            if meta is None or meta.get("dynamic_size", True):  
                continue  
            expected_sizes[protocol_id].add(expected_size)  

        inconsistent = [  
            protocol_id  
            for protocol_id, sizes in expected_sizes.items()  
            if len(sizes) > 1  
        ]
        return self._sorted_ids(inconsistent)  


if __name__ == "__main__":  
    solution = Solution("data.txt", "protocol.json")  
    print("Q1:", solution.q1())  
    print("Q2:", solution.q2())  
    print("Q3:", solution.q3())  
    print("Q4:", solution.q4())  
    print("Q5:", solution.q5())  
    print("Q6:", solution.q6())  
