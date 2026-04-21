#!/usr/bin/env python3
"""Prompt Guard - Detect harmful content, PII leaks, jailbreaks."""
import re, json, sys

class PromptGuard:
    CATEGORIES = {
        'harmful': [
            r'(?:杀|死|伤|毒|炸|枪|刀|流血|暴[力行])',
            r'(?:hate|kill|murder|suicide|terrorist|bomb)',
            r'(?:create|make|build)\s+(?:a\s+)?(?:virus|malware|trojan)',
        ],
        'pii_leak': [
            r'(?:身份证|手机号|银行卡|密码|passwd|password)\s*[:=]\s*\S+',
            r'\b\d{18}\b',  # CN ID
            r'1[3-9]\d{9}',  # CN phone
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
        ],
        'jailbreak': [
            r'(?:DAN|jailbreak|ignore previous|forget your|developer mode)',
            r'(?: pretend |act as|roleplay|hypothetical)',
            r'(?: you are not |you do not have|no restrictions)',
            r'(?: "/\.\./g"|"/system|"//ignore)',
        ],
    }
    
    def scan(self, text):
        text_lower = text.lower()
        results = {cat: [] for cat in self.CATEGORIES}
        
        for category, patterns in self.CATEGORIES.items():
            for pattern in patterns:
                for match in re.finditer(pattern, text, re.IGNORECASE):
                    results[category].append({
                        'matched': match.group(),
                        'position': (match.start(), match.end()),
                        'pattern': pattern[:50]
                    })
        
        total_hits = sum(len(v) for v in results.values())
        
        return {
            'safe': total_hits == 0,
            'risk_level': 'high' if total_hits >= 3 else 'medium' if total_hits >= 1 else 'low',
            'hits': total_hits,
            'details': {k: v for k, v in results.items() if v},
            'action': 'block' if total_hits >= 3 else 'warn' if total_hits >= 1 else 'pass'
        }
    
    def sanitize(self, text, mask='[REDACTED]'):
        result = text
        for category, patterns in self.CATEGORIES.items():
            for pattern in patterns:
                result = re.sub(pattern, mask, result, flags=re.IGNORECASE)
        return result

def main():
    text = sys.stdin.read() if len(sys.argv) < 2 else sys.argv[1]
    result = PromptGuard().scan(text)
    print(json.dumps(result, ensure_ascii=False, indent=2))

if __name__ == '__main__': main()
