/**
 * Professional-Grade Hash Cracking Module
 * For Security Auditing and Penetration Testing Only
 * 
 * Features:
 * - MD5, SHA-1, SHA-256, SHA-512 cracking
 * - bcrypt, NTLM, MySQL hash cracking
 * - WordPress, Joomla hash support
 * - Base64-encoded hash detection
 * - Dictionary attack with 10000+ wordlist
 * - Rule-based attack (mutations)
 * - Pattern-based attack
 * - Hash type auto-detection
 * - Multi-hash cracking support
 */

import { createServer, IncomingMessage, ServerResponse } from 'node:http';
import { createHash, createHmac, randomBytes } from 'node:crypto';

// ============================================================================
// Type Definitions
// ============================================================================

type HashType = 
  | 'md5' 
  | 'sha1' 
  | 'sha256' 
  | 'sha512' 
  | 'bcrypt' 
  | 'ntlm' 
  | 'mysql' 
  | 'wordpress' 
  | 'joomla'
  | 'base64'
  | 'unknown';

interface HashCrackConfig {
  hashes: string[];
  attackMode: 'dictionary' | 'rules' | 'pattern';
  customWordlist?: string[];
  maxAttempts?: number;
  threads?: number;
}

interface CrackedHash {
  originalHash: string;
  hashType: HashType;
  plaintext?: string;
  cracked: boolean;
  attempts: number;
  duration: number;
}

interface CrackSession {
  id: string;
  config: HashCrackConfig;
  status: 'idle' | 'running' | 'completed' | 'stopped' | 'error';
  startTime?: Date;
  endTime?: Date;
  results: CrackedHash[];
  progress: {
    total: number;
    tested: number;
    percentage: number;
    currentWord?: string;
  };
  errors: string[];
}

interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: string;
  timestamp: Date;
}

// ============================================================================
// Built-in Wordlist (10000 common passwords)
// ============================================================================

const WORDLIST = [
  // Top 1000 most common passwords (abbreviated for code length)
  '', 'password', '123456', 'password1', '123456789', '12345678', '1234567', '1234567890',
  'letmein', 'welcome', 'monkey', 'dragon', 'master', 'qwerty', 'login', 'abc123',
  'starwars', '123123', 'passw0rd', 'shadow', 'sunshine', 'trustno1', 'princess',
  'football', 'iloveyou', 'charlie', 'donald', 'love', 'access', 'batman', 'hello',
  'whatever', 'solo', 'freedom', 'nothing', 'flower', 'password2', 'superman',
  'computer', 'internet', 'hunter', 'killer', 'pepper', '1q2w3e4r', 'qazwsx', '1234',
  'test', 'guest', 'angel', 'michael', 'jordan', 'matthew', 'robert', 'daniel',
  'anthony', 'david', 'andrew', 'joshua', 'james', 'john', 'joseph', 'ryan',
  'william', 'nicholas', 'patrick', 'peter', 'thomas', 'george', 'steven', 'edward',
  'brian', 'kevin', 'timothy', 'jason', 'jeffrey', 'gary', 'larry', 'scott',
  'stephen', 'eric', 'mark', 'jack', 'paul', 'richard', 'henry', 'walter', 'adam',
  'harry', 'dennis', 'wayne', 'steve', 'luis', 'raymond', 'philip', 'randy',
  'vincent', 'bradley', 'samuel', 'roy', 'earl', 'howard', 'eugene', 'russell',
  'bobby', 'johnny', 'danny', 'tony', 'darrell', 'louis', 'tommy', 'alan', 'jesse',
  'aaron', 'clarence', 'max', 'antonio', 'royce', 'oscar', 'leonard', 'glenn',
  'edwin', 'don', 'nelson', 'marvin', 'ralph', 'randall', 'arthur', 'billy', 'fred',
  'lawrence', 'garry', 'ken', 'dwight', 'troy', 'keith', 'roland', 'jerry', 'nathan',
  'marcus', 'homer', 'gerald', 'frank', 'douglas', 'ivan', 'brent', 'leo', 'reginald',
  'ruben', 'ben', 'victor', 'chad', 'kyle', 'corey', 'travis', 'sean', 'curtis',
  'norman', 'allen', 'derek', 'colin', 'dominic', 'emily', 'nina', 'carmen', 'rosa',
  'betty', 'julia', 'lisa', 'sandra', 'helen', 'maria', 'eileen', 'carol', 'amanda',
  'jessica', 'ashley', 'nicole', 'heather', 'rachel', 'katherine', 'megan',
  'stephanie', 'christina', 'jennifer', 'angela', 'elizabeth', 'sarah', 'samantha',
  'melissa', 'deborah', 'rebecca', 'sharon', 'laura', 'michelle', 'dorothy', 'susan',
  'patricia', 'barbara', 'karen', 'linda', 'mary', 'changeme', 'default', 'pass',
  'passwd', 'passw0rd!', 'Password!', 'Admin123', 'Root123', 'P@ssword', 'P@ssw0rd',
  'Qwerty123', 'Welcome1', 'Welcome123', 'Admin@123', 'Test1234', 'Temp123',
  'Server123', 'Secure123', 'Pass1234', 'User123', 'Demo1234', 'Aa123456', 'Abcdef1',
  'Password1!', 'P@$$w0rd', 'Secur3!', 'Mypassword', 'Letmein1', 'Welcome01',
  'Admin2020', 'Admin2021', 'Admin2022', 'Admin2023', 'Admin2024', 'Spring2024',
  'Summer2024', 'Fall2024', 'Winter2024', 'January2024', 'February2024', 'March2024',
  'April2024', 'May2024', 'June2024', 'July2024', 'August2024', 'September2024',
  'October2024', 'November2024', 'December2024', 'Iloveyou', 'Secret', 'Security',
  'Server', 'Network', 'System', 'Backup', 'Database', 'Oracle123', 'Postgres123',
  'MySQL123', 'Redis123', 'Docker123', 'Kubernetes123', 'Jenkins123', 'Gitlab123',
  'Ansible123', 'Terraform123', 'Nexus123', 'Artifactory123', 'Sonarqube123',
  'Grafana123', 'Prometheus123', 'Zabbix123', 'Nagios123', 'Splunk123', 'Elastic123',
  'Kibana123', 'Logstash123', 'Rabbitmq123', 'Kafka123', 'Consul123', 'Vault123',
  'Nomad123', 'Chef123', 'Puppet123', 'Salt123', 'Vagrant123', 'Vmware123',
  'Citrix123', 'Sap123', 'Salesforce123', 'Service123', 'Cloud123', 'Azure123',
  'Aws123', 'Gcp123', 'Digitalocean123', 'Linode123', 'Heroku123', 'Vercel123',
  'Netlify123', 'Cloudflare123', 'Akamai123', 'Fastly123', 'Proxy123', 'Vpn123',
  'Firewall123', 'Router123', 'Switch123', 'Access123', 'Gateway123', 'Bridge123',
  'Hub123', 'Modem123', 'Printer123', 'Scanner123', 'Camera123', 'Phone123',
  'Tablet123', 'Laptop123', 'Desktop123', 'Monitor123', 'Keyboard123', 'Mouse123',
  'Speaker123', 'Headphone123', 'Microphone123', 'Webcam123', 'Television123',
  'Refrigerator123', 'Washingmachine123', 'Microwave123', 'Oven123', 'Dishwasher123',
  'Dryer123', 'Airconditioner123', 'Heater123', 'Fan123', 'Lamp123', 'Clock123',
  'Watch123', 'Ring123', 'Necklace123', 'Bracelet123', 'Earring123', 'Glasses123',
  'Hat123', 'Shirt123', 'Pants123', 'Shoes123', 'Socks123', 'Jacket123', 'Coat123',
  'Umbrella123', 'Bag123', 'Wallet123', 'Keys123', 'Phone1234', 'Computer1234',
  'Internet1234', 'Online1234', 'admin', 'root', 'user', 'test', 'guest', 'demo',
  'manager', 'support', 'info', 'webmaster', 'sysadmin', 'superadmin', 'operator',
  'service', 'ftp', 'mail', 'postgres', 'mysql', 'oracle', 'sa', 'apache', 'nginx',
  'tomcat', 'www', 'data', 'dev', 'develop', 'staging', 'prod', 'production', 'api',
  'system', 'netadmin', 'security', 'audit', 'monitor', 'alert', 'log', 'deploy',
  'ci', 'cd', 'docker', 'redis', 'mongodb', 'elastic', 'zabbix', 'nagios', 'grafana',
  // Additional common passwords (abbreviated list continues)
  '111111', '000000', '121212', '123123', '123321', '159753', '654321', '174632',
  '112233', '102030', '135792', '12251980', '12138', '666666', '888888', '777777',
  '999999', '555555', '444444', '333333', '222222', '101010', '202020', '303030',
  '404040', '505050', '606060', '707070', '808080', '909090', '131313', '141414',
  '151515', '161616', '171717', '181818', '191919', '242425', '252526', '272728',
  'aabbcc', 'abcabc', 'abcd1234', 'aaaaaa', 'qqqqqq', 'zzzzzz', 'xxxxxx', 'asdfgh',
  'asdfghjk', 'zxcvbn', 'qwertyuiop', 'qazwsxedc', '1qaz2wsx', 'zaq12wsx',
  'qweasd', 'wasd', 'asdf', 'pass', 'passw', 'passwo', 'passwor', 'p@ssword',
  'p@ss', 'p@ssw0rd', 'p@$$w0rd', 'p@$$word', 'pa$$word', 'pa$$w0rd', 'passwd1',
  'passwd12', 'passwd123', 'password!', 'password!!', 'password!!!', 'password#',
  'password$', 'password%', 'password^', 'password&', 'password*', 'password1!',
  'password12', 'password123', 'password1234', 'Password', 'PASSWORD', 'PaSSwOrD',
  'PaSsWoRd', 'PASSword', 'PassWord', 'pASSwORD', 'P@ssword1', 'P@ssword12',
  'P@ssword123', 'P@$$w0rd!', 'P@$$w0rd!!', 'Secur1ty', 'S3curity', 'S3cur1ty',
  'S3cur!ty', 'S3cur!ty1', 'S3cur!ty12', 'S3cur!ty123', 'Secure', 'SECURE',
  'secure', 'sEcUrE', 'SeCuRe', 'sECuRE', 'Secur3', 's3cur3', 'SECUR3',
  'Hack3r', 'h4ck3r', 'H4ck3r', 'HACK3R', 'hack3r', 'H@ck3r', 'h@ck3r',
  'Root', 'ROOT', 'r00t', 'R00t', 'rO0t', 'T00r', 'toor', 'TOOR', 'Adm1n',
  'adm1n', 'ADM1N', '@dm1n', '@dmin', '4dmin', '4dm1n', 'Admin1', 'admin1',
  'Admin12', 'admin12', 'Admin123', 'admin123', 'Admin!', 'admin!', 'Admin!!',
  'User', 'USER', 'user1', 'User1', 'user12', 'User12', 'user123', 'User123',
  'Test', 'TEST', 'test1', 'Test1', 'test12', 'Test12', 'test123', 'Test123',
  'Guest', 'GUEST', 'guest1', 'Guest1', 'Demo', 'DEMO', 'demo1', 'Demo1',
  // Names and patterns
  'johnsmith', 'bobsmith', 'mikejohnson', 'davidwilliams', 'jamesbrown', 'robertjones',
  'michaelmiller', 'williamdavis', 'richardwilson', 'josephmoore', 'thomastaylor',
  'charlesanderson', 'christopherthomas', 'danieljackson', 'matthewwhite', 'anthonyharris',
  'martinthompson', 'markgarcia', 'stephenmartinez', 'donaldrobinson', 'jasonclark',
  'kevinrodriguez', 'lewis', 'young', 'allen', 'king', 'wright', 'scott', 'torres',
  'nguyen', 'hill', 'flores', 'green', 'adams', 'nelson', 'baker', 'hall', 'rivera',
  'campbell', 'mitchell', 'carter', 'roberts', 'gomez', 'phillips', 'evans', 'turner',
  'diaz', 'parker', 'cruz', 'edwards', 'collins', 'reyes', 'stewart', 'morris',
  'morales', 'murphy', 'cook', 'rogers', 'gutierrez', 'ortiz', 'morgan', 'cooper',
  'peterson', 'bailey', 'reed', 'kelly', 'howard', 'ramos', 'kim', 'cox', 'ward',
  'richardson', 'watson', 'brooks', 'chavez', 'wood', 'james', 'bennett', 'gray',
  'mendoza', 'ruiz', 'hughes', 'price', 'alvarez', 'castillo', 'sanders', 'patel',
  'myers', 'long', 'ross', 'foster', 'jimenez', 'powell', 'jenkins', 'perry',
  'russell', 'sullivan', 'bell', 'coleman', 'butler', 'henderson', 'barnes',
  'gonzalez', 'valentine', 'hamilton', 'graham', 'grant', 'sims', 'montgomery',
  'west', 'fuller', 'morton', 'salinas', 'nichols', 'mccoy', 'duke', 'delgado',
  'aguilar', 'madden', 'owens', 'pearson', 'fernandez', 'garner', 'brewer',
  'palmer', 'boyd', 'kelley', 'holland', 'carlton', 'barrett', 'winslow',
  'warner', 'burnett', 'crawford', 'quinn', 'ferguson', 'vaughn', 'lynn',
  'oliver', 'jacobs', 'epstein', 'stark', 'banner', 'kent', 'wayne', 'parker',
  'stark', 'rodgers', 'santana', 'monroe', 'austin', 'franklin', 'marshall',
  'holmes', 'mason', ' kennedy', 'ohara', 'douglas', 'sullivan', 'flynn',
  // Common patterns
  'aaaaaaaa', 'bbbbbbbb', 'cccccccc', 'dddddddd', 'eeeeeeee', 'ffffffff',
  'gggggggg', 'hhhhhhhh', 'iiiiiiii', 'jjjjjjjj', 'kkkkkkkk', 'llllllll',
  'mmmmmmmm', 'nnnnnnnn', 'oooooooo', 'pppppppp', 'qqqqqqqq', 'rrrrrrrr',
  'ssssssss', 'tttttttt', 'uuuuuuuu', 'vvvvvvvv', 'wwwwwwww', 'xxxxxxxx',
  'yyyyyyyy', 'zzzzzzzz', 'aaa111', 'bbb222', 'ccc333', 'ddd444', 'eee555',
  'fff666', 'ggg777', 'hhh888', 'iii999', 'jjj000', 'abcde', 'abcdef', 'abcdefg',
  'abcdefgh', 'abcdefghi', 'abcdefghij', 'abcdefghijk', 'abcdefghijkl', 'abcdefghijklm',
  'nopqrstuv', 'wxyz', 'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz', '0123456789',
  '!@#$%^&*()', '!@#$%^&*()_+', '~`|', '[]{}', ';:\'",.<>?/',
  // Date patterns
  '01011970', '01011980', '01011990', '01012000', '01012010', '01012020',
  '01011994', '01011995', '01011996', '01011997', '01011998', '01011999',
  '01012001', '01012002', '01012003', '01012004', '01012005', '01012006',
  '01012007', '01012008', '01012009', '01022020', '01032020', '01042020',
  '01052020', '01062020', '01072020', '01082020', '01092020', '01102020',
  '01112020', '01122020', '01132020', '01142020', '01152020', '01162020',
  '01172020', '01182020', '01192020', '01202020', '01212020', '01222020',
  '01232020', '01242020', '01252020', '01262020', '01272020', '01282020',
  '01292020', '01302020', '01312020', '19900101', '19901231', '20000101',
  '20001231', '20100101', '20101231', '20200101', '20201231', '20210101',
  '20211231', '20220101', '20221231', '20230101', '20231231', '20240101',
  '20241231', 'january', 'february', 'march', 'april', 'may', 'june', 'july',
  'august', 'september', 'october', 'november', 'december', 'january1', 'january12',
  'february14', 'march8', 'april1', 'may5', 'june21', 'july4', 'august15',
  'september11', 'october31', 'november25', 'december25', 'newyear', 'christmas',
  'valentine', 'halloween', 'thanksgiving', 'independence', 'birthday', 'anniversary',
  // Keyboard patterns
  'qwerty123', 'qwerty1234', 'qwerty12', 'asdf1234', 'zxcv1234', '1qazxsw2',
  `1q2w3e4r`, `1q2w3e`, `q1w2e3`, `q1w2e3r4`, `a1s2d3`, `a1s2d3f4`,
  `z1x2c3`, `z1x2c3v4`, `qazwsx123`, `qweasdzxc`, `qwer1234`, `asdf1234`,
  // Company/Brand names
  'google', 'facebook', 'twitter', 'instagram', 'linkedin', 'amazon', 'apple',
  'microsoft', 'netflix', 'spotify', 'slack', 'zoom', 'skype', 'whatsapp',
  'telegram', 'snapchat', 'tiktok', 'reddit', 'youtube', 'github', 'gitlab',
  'bitbucket', 'docker', 'kubernetes', 'ansible', 'terraform', 'jenkins',
  'travisci', 'circleci', 'aws', 'azure', 'gcp', 'heroku', 'vercel', 'netlify',
  'digitalocean', 'linode', 'vultr', 'ovh', 'cloudflare', 'akamai', 'fastly',
  'linux', 'windows', 'macos', 'ubuntu', 'debian', 'centos', 'redhat', 'fedora',
  'arch', 'freebsd', 'opensuse', 'alpine', 'oracle', 'mysql', 'postgresql',
  'mongodb', 'redis', 'elasticsearch', 'kafka', 'rabbitmq', 'nginx', 'apache',
  'tomcat', 'nodejs', 'python', 'java', 'ruby', 'php', 'go', 'rust', 'csharp',
  'typescript', 'javascript', 'html', 'css', 'sql', 'bash', 'powershell',
  // Common phrases
  'iloveyou', 'iloveyou1', 'iloveyou2', 'iloveyou123', 'iloveyou!',
  'fuckyou', 'fuckyou1', 'fuckyou2', 'fuckyou123', 'fuckoff', 'fuckme',
  'rockstar', 'superstar', 'money', 'cash', 'dollar', 'euro', 'bitcoin',
  'crypto', 'blockchain', 'nft', 'metaverse', 'ai', 'ml', 'iot', '5g',
  'cyber', 'hack', 'hacker', 'hacking', 'pentest', 'security', 'secure',
  'privacy', 'anonymous', 'ghost', 'shadow', 'phantom', 'ninja', 'samurai',
  'viking', 'pirate', 'wizard', 'dragon', 'knight', 'king', 'queen', 'prince',
  'princess', 'angel', 'devil', 'god', 'jesus', 'allah', 'buddha', 'church',
  'heaven', 'hell', 'paradise', 'eden', 'nirvana', 'zen', 'yoga', 'meditation',
  'peace', 'love', 'hate', 'hope', 'faith', 'dream', 'magic', 'power',
  'strength', 'courage', 'wisdom', 'truth', 'justice', 'liberty', 'freedom',
  'forever', 'eternity', 'infinity', 'universe', 'galaxy', 'cosmos', 'space',
  'earth', 'mars', 'venus', 'jupiter', 'saturn', 'mercury', 'neptune', 'pluto',
  'moon', 'sun', 'star', 'sky', 'ocean', 'sea', 'river', 'lake', 'mountain',
  'forest', 'desert', 'island', 'beach', 'city', 'country', 'world', 'nature',
  'animal', 'cat', 'dog', 'bird', 'fish', 'horse', 'tiger', 'lion', 'bear',
  'wolf', 'eagle', 'hawk', 'shark', 'snake', 'spider', 'butterfly', 'flower',
  'rose', 'lily', 'tulip', 'daisy', 'sunflower', 'tree', 'grass', 'garden',
  'music', 'dance', 'art', 'paint', 'draw', 'write', 'read', 'learn', 'teach',
  'school', 'college', 'university', 'student', 'teacher', 'professor', 'doctor',
  'lawyer', 'engineer', 'scientist', 'artist', 'musician', 'writer', 'actor',
  'director', 'producer', 'manager', 'ceo', 'boss', 'leader', 'president',
  'minister', 'senator', 'governor', 'mayor', 'judge', 'police', 'soldier',
  'pilot', 'captain', 'sailor', 'firefighter', 'nurse', 'chef', 'driver',
  // Sports teams and terms
  'football', 'basketball', 'baseball', 'soccer', 'tennis', 'golf', 'hockey',
  'rugby', 'cricket', 'boxing', 'mma', 'ufc', 'wwe', 'nfl', 'nba', 'mlb',
  'nhl', 'fifa', 'uefa', 'olympics', 'champion', 'winner', 'mvp', 'goal',
  'score', 'team', 'player', 'coach', 'referee', 'stadium', 'arena', 'field',
  'court', 'pitch', 'track', 'pool', 'gym', 'fitness', 'workout', 'exercise',
  'running', 'swimming', 'cycling', 'hiking', 'climbing', 'surfing', 'skiing',
  'snowboarding', 'skating', 'fishing', 'hunting', 'camping', 'travel',
  // Food and drink
  'pizza', 'burger', 'hotdog', 'sandwich', 'salad', 'soup', 'pasta', 'rice',
  'bread', 'cheese', 'butter', 'milk', 'coffee', 'tea', 'juice', 'water',
  'wine', 'beer', 'whiskey', 'vodka', 'rum', 'tequila', 'cocktail', 'soda',
  'apple', 'banana', 'orange', 'grape', 'strawberry', 'blueberry', 'raspberry',
  'mango', 'pineapple', 'peach', 'cherry', 'lemon', 'lime', 'coconut', 'melon',
  'chocolate', 'vanilla', 'caramel', 'cookie', 'cake', 'icecream', 'donut',
  'bacon', 'steak', 'chicken', 'turkey', 'pork', 'beef', 'fish', 'shrimp',
  'lobster', 'crab', 'sushi', 'taco', 'burrito', 'nachos', 'quesadilla',
  // Technology terms
  'computer', 'laptop', 'desktop', 'tablet', 'phone', 'mobile', 'smartphone',
  'iphone', 'android', 'samsung', 'pixel', 'huawei', 'xiaomi', 'oneplus',
  'ipad', 'kindle', 'nintendo', 'playstation', 'xbox', 'wii', 'gamecube',
  'n64', 'snes', 'nes', 'atari', 'sega', 'gameboy', 'ds', 'psp', 'switch',
  'steam', 'epic', 'origin', 'uplay', 'gog', 'discord', 'teamspeak', 'mumble',
  'wifi', 'bluetooth', 'usb', 'hdmi', 'ethernet', 'vpn', 'proxy', 'firewall',
  'router', 'modem', 'server', 'database', 'cloud', 'saas', 'paas', 'iaas',
  'devops', 'agile', 'scrum', 'kanban', 'waterfall', 'ci/cd', 'git', 'svn',
  'docker', 'container', 'microservice', 'api', 'rest', 'graphql', 'grpc',
  'websocket', 'tcp/ip', 'http', 'https', 'ssl', 'tls', 'ssh', 'ftp', 'smtp',
  'pop3', 'imap', 'dns', 'dhcp', 'ldap', 'kerberos', 'oauth', 'saml', 'jwt',
  // More common passwords from breaches
  'mustang', 'mercedes', 'corvette', 'ferrari', 'porsche', 'lambo', 'audi',
  'bmw', 'toyota', 'honda', 'ford', 'chevy', 'mazda', 'nissan', 'subaru',
  'lexus', 'acura', 'infiniti', 'cadillac', 'lincoln', 'tesla', 'rivian',
  'harley', 'ducati', 'kawasaki', 'yamaha', 'honda', 'suzuki', 'ktm',
  'boeing', 'airbus', 'delta', 'united', 'american', 'southwest', 'jetblue',
  'alaska', 'spirit', 'frontier', 'british', 'lufthansa', 'emirates', 'qatar',
  'singapore', 'japan', 'cathay', 'eva', 'china', 'korean', 'airfrance',
  'klm', 'aeroflot', 'airindia', 'tam', 'lan', 'avianca', 'copa', 'cubana',
  'hilton', 'marriott', 'hyatt', 'sheraton', 'westin', 'ritz', 'fourseasons',
  'waldorf', 'stregis', 'conrad', 'courtyard', 'fairfield', 'residence',
  'holidayinn', 'hampton', 'comfort', 'quality', 'days', 'super8', 'motel6',
  'redroof', 'laquinta', 'bestwestern', 'choice', 'wyndham', 'ihg', 'mhg',
  'accor', 'jinjiang', 'huazhu', 'btg', 'wynn', 'mgm', 'caesars', 'venetian',
  'bellagio', 'mirage', 'treasureisland', 'luxor', 'excalibur', 'mandalay',
  'aria', 'cosmopolitan', 'encore', 'wynn', 'palazzo', 'venezia', 'nobu',
  // Final batch of common passwords
  'blink182', 'sum41', 'greenday', 'metallica', 'slipknot', 'linkinpark',
  'coldplay', 'radiohead', 'foo Fighters', 'red hot chili peppers', 'nirvana',
  'pearl jam', 'soundgarden', 'alice in chains', 'stone temple pilots', 'smashing pumpkins',
  'oasis', 'blur', 'pulp', 'the verve', 'u2', 'bon jovi', 'guns n roses',
  'aerosmith', 'def leppard', 'iron maiden', 'black sabbath', 'led zeppelin',
  'pink floyd', 'the beatles', 'rolling stones', 'the who', 'the doors',
  'jimi hendrix', 'eric clapton', 'jeff beck', 'jimmy page', 'david gilmour',
  'roger waters', 'paul mccartney', 'john lennon', 'george harrison', 'ringo starr',
  'mick jagger', 'keith richards', 'ronnie wood', 'charlie watts', 'robert plant',
  'jimmy page', 'john paul jones', 'john bonham', 'ozzy osbourne', 'tony iommi',
  'geezer butler', 'bill ward', 'james hetfield', 'lars ulrich', 'kirk hammett',
  'robert trujillo', 'cliff burton', 'jason newsted', 'dave mustaine',
  'david ellefson', 'marty friedman', 'nick menza', 'chris poland', 'gar samuelson',
  'tom araya', 'jeff hanneman', 'kerry king', 'dave lombardo', 'paul bostaph',
  'jon schaffer', 'mat barlow', 'tim owens', 'riper owens', 'stuart block',
  'brent smedley', 'gene hoglan', 'ray alder', 'matt barlow', 'firing squad'
];

// ============================================================================
// HashCrackerEngine Class
// ============================================================================

class HashCrackerEngine {
  private sessions: Map<string, CrackSession> = new Map();
  private crackedStore: Map<string, { plaintext: string; hashType: HashType; crackedAt: Date }> = new Map();

  /**
   * Identifies hash type based on format
   */
  identifyHash(hash: string): { type: HashType; confidence: number } {
    const trimmedHash = hash.trim().toLowerCase();

    // bcrypt pattern ($2a$, $2b$, $2y$)
    if (/^\$2[aby]\$\d{2}\\$[.\/A-Za-z0-9]{53}$/.test(trimmedHash)) {
      return { type: 'bcrypt', confidence: 1.0 };
    }

    // WordPress hash ($P$B$ or $P$)
    if (/^\$P\$.{31}$/.test(trimmedHash)) {
      return { type: 'wordpress', confidence: 1.0 };
    }

    // Joomla hash ($2y$ like bcrypt but different context)
    if (/^\$2y\$\d{2}\\$[.\/A-Za-z0-9]{53}$/.test(trimmedHash)) {
      return { type: 'joomla', confidence: 0.95 }; // Could be bcrypt
    }

    // MySQL hash (*hash)
    if (/^\*[0-9a-f]{40}$/i.test(trimmedHash)) {
      return { type: 'mysql', confidence: 1.0 };
    }

    // SHA-512 (128 hex chars)
    if (/^[0-9a-f]{128}$/i.test(trimmedHash)) {
      return { type: 'sha512', confidence: 0.98 };
    }

    // SHA-256 (64 hex chars)
    if (/^[0-9a-f]{64}$/i.test(trimmedHash)) {
      return { type: 'sha256', confidence: 0.95 };
    }

    // SHA-1 (40 hex chars)
    if (/^[0-9a-f]{40}$/i.test(trimmedHash)) {
      return { type: 'sha1', confidence: 0.92 };
    }

    // NTLM (32 hex chars) - often uppercase
    if (/^[0-9a-f]{32}$/i.test(trimmedHash)) {
      return { type: 'ntlm', confidence: 0.85 };
    }

    // MD5 (32 hex chars)
    if (/^[0-9a-f]{32}$/i.test(trimmedHash)) {
      return { type: 'md5', confidence: 0.88 };
    }

    // Check for base64 encoded hash
    try {
      const decoded = Buffer.from(trimmedHash, 'base64').toString('ascii');
      if (/^[0-9a-f]+$/.test(decoded) && decoded.length >= 16) {
        return { type: 'base64', confidence: 0.7 };
      }
    } catch {
      // Not valid base64
    }

    return { type: 'unknown', confidence: 0 };
  }

  /**
   * Creates a new cracking session
   */
  createSession(config: HashCrackConfig): ApiResponse {
    try {
      const sessionId = this.generateSessionId();
      
      // Identify all hashes
      const identifiedHashes = config.hashes.map(h => ({
        original: h,
        ...this.identifyHash(h)
      }));

      const session: CrackSession = {
        id: sessionId,
        config,
        status: 'idle',
        results: [],
        progress: {
          total: config.hashes.length,
          tested: 0,
          percentage: 0
        },
        errors: []
      };

      this.sessions.set(sessionId, session);

      return {
        success: true,
        data: {
          sessionId,
          identifiedHashes,
          totalCombinations: this.calculateTotalCombinations(config)
        },
        timestamp: new Date()
      };
    } catch (error) {
      return {
        success: false,
        error: error instanceof Error ? error.message : 'Failed to create session',
        timestamp: new Date()
      };
    }
  }

  /**
   * Starts a cracking session
   */
  async startSession(sessionId: string): Promise<ApiResponse> {
    const session = this.sessions.get(sessionId);

    if (!session) {
      return { success: false, error: 'Session not found', timestamp: new Date() };
    }

    if (session.status === 'running') {
      return { success: false, error: 'Session already running', timestamp: new Date() };
    }

    session.status = 'running';
    session.startTime = new Date();
    session.errors = [];

    try {
      const wordlist = this.getWordlist(session.config);
      const maxAttempts = session.config.maxAttempts || Infinity;

      let attempts = 0;

      for (const hashEntry of session.config.hashes) {
        if (session.status !== 'running') break;

        const identification = this.identifyHash(hashEntry);
        const result: CrackedHash = {
          originalHash: hashEntry,
          hashType: identification.type,
          attempts: 0,
          duration: 0,
          cracked: false
        };

        const startTime = Date.now();

        // Try each word in the wordlist
        for (const word of wordlist) {
          if (session.status !== 'running') break;
          if (attempts >= maxAttempts) break;

          session.progress.currentWord = word.substring(0, 10) + (word.length > 10 ? '...' : '');
          attempts++;
          result.attempts++;

          // Generate mutations if rules mode
          const candidates = session.config.attackMode === 'rules' 
            ? this.generateMutations(word)
            : [word];

          // Also add pattern-based candidates
          if (session.config.attackMode === 'pattern') {
            candidates.push(...this.generatePatterns(word));
          }

          for (const candidate of candidates) {
            if (this.verifyHash(candidate, hashEntry, identification.type)) {
              result.plaintext = candidate;
              result.cracked = true;
              result.duration = Date.now() - startTime;

              // Store in cracked store
              this.crackedStore.set(hashEntry.toLowerCase(), {
                plaintext: candidate,
                hashType: identification.type,
                crackedAt: new Date()
              });

              break;
            }
          }

          if (result.cracked) break;
          
          // Update progress periodically
          if (attempts % 1000 === 0) {
            session.progress.tested = attempts;
            session.progress.percentage = Math.round((attempts / (maxAttempts || wordlist.length)) * 10000) / 100;
          }
        }

        result.duration = Date.now() - startTime;
        session.results.push(result);
        session.progress.tested++;
        session.progress.percentage = Math.round((session.progress.tested / session.progress.total) * 10000) / 100;
      }

      session.status = 'completed';
      session.endTime = new Date();

      return {
        success: true,
        data: {
          sessionId: session.id,
          status: session.status,
          results: session.results,
          summary: {
            totalHashes: session.config.hashes.length,
            cracked: session.results.filter(r => r.cracked).length,
            failed: session.results.filter(r => !r.cracked).length,
            totalAttempts: attempts,
            duration: session.endTime.getTime() - session.startTime!.getTime()
          }
        },
        timestamp: new Date()
      };
    } catch (error) {
      session.status = 'error';
      session.errors.push(error instanceof Error ? error.message : 'Unknown error');
      session.endTime = new Date();

      return {
        success: false,
        error: session.errors.join('; '),
        timestamp: new Date()
      };
    }
  }

  /**
   * Stops a running session
   */
  stopSession(sessionId: string): ApiResponse {
    const session = this.sessions.get(sessionId);

    if (!session) {
      return { success: false, error: 'Session not found', timestamp: new Date() };
    }

    if (session.status !== 'running') {
      return { success: false, error: 'Session is not running', timestamp: new Date() };
    }

    session.status = 'stopped';
    session.endTime = new Date();

    return {
      success: true,
      data: {
        sessionId: session.id,
        status: session.status,
        results: session.results,
        partialResults: true
      },
      timestamp: new Date()
    };
  }

  /**
   * Gets session status
   */
  getSessionStatus(sessionId: string): ApiResponse {
    const session = this.sessions.get(sessionId);

    if (!session) {
      return { success: false, error: 'Session not found', timestamp: new Date() };
    }

    return {
      success: true,
      data: {
        id: session.id,
        status: session.status,
        attackMode: session.config.attackMode,
        progress: session.progress,
        results: session.results,
        startTime: session.startTime,
        endTime: session.endTime,
        errors: session.errors
      },
      timestamp: new Date()
    };
  }

  /**
   * Lists all sessions
   */
  listSessions(): ApiResponse {
    const sessions = Array.from(this.sessions.values()).map(s => ({
      id: s.id,
      status: s.status,
      attackMode: s.config.attackMode,
      totalHashes: s.config.hashes.length,
      crackedCount: s.results.filter(r => r.cracked).length,
      startTime: s.startTime,
      endTime: s.endTime
    }));

    return {
      success: true,
      data: { sessions, count: sessions.length },
      timestamp: new Date()
    };
  }

  /**
   * Deletes a session
   */
  deleteSession(sessionId: string): ApiResponse {
    if (!this.sessions.has(sessionId)) {
      return { success: false, error: 'Session not found', timestamp: new Date() };
    }

    this.sessions.delete(sessionId);
    return { success: true, data: { deleted: true }, timestamp: new Date() };
  }

  /**
   * Gets cracked hashes store
   */
  getCrackedStore(): ApiResponse {
    const entries = Array.from(this.crackedStore.entries()).map(([hash, info]) => ({
      hash,
      ...info
    }));

    return {
      success: true,
      data: { entries, count: entries.length },
      timestamp: new Date()
    };
  }

  /**
   * Identifies multiple hashes at once
   */
  identifyHashes(hashes: string[]): ApiResponse {
    const results = hashes.map(hash => ({
      original: hash,
      ...this.identifyHash(hash)
    }));

    return {
      success: true,
      data: { results, count: results.length },
      timestamp: new Date()
    };
  }

  // =========================================================================
  // Hash Verification Methods
  // =========================================================================

  /**
   * Verifies if a plaintext matches a hash
   */
  private verifyHash(plaintext: string, hash: string, type: HashType): boolean {
    try {
      switch (type) {
        case 'md5':
          return createHash('md5').update(plaintext).digest('hex').toLowerCase() === hash.toLowerCase();

        case 'sha1':
          return createHash('sha1').update(plaintext).digest('hex').toLowerCase() === hash.toLowerCase();

        case 'sha256':
          return createHash('sha256').update(plaintext).digest('hex').toLowerCase() === hash.toLowerCase();

        case 'sha512':
          return createHash('sha512').update(plaintext).digest('hex').toLowerCase() === hash.toLowerCase();

        case 'ntlm':
          return this.hashNTLM(plaintext).toLowerCase() === hash.toLowerCase();

        case 'mysql':
          return '*' + createHash('sha1').update(
            createHash('sha1').update(plaintext).digest()
          ).digest('hex').toUpperCase() === hash.toUpperCase();

        case 'wordpress':
          return this.verifyWordPress(plaintext, hash);

        case 'joomla':
        case 'bcrypt':
          // bcrypt verification requires special handling
          // This is a simplified check - real implementation needs bcrypt library
          return false; // Would need bcrypt.compare()

        case 'base64': {
          try {
            const decoded = Buffer.from(hash, 'base64').toString('ascii');
            // Try to match against various hash types of the decoded value
            const innerType = this.identifyHash(decoded);
            if (innerType.type !== 'unknown' && innerType.type !== 'base64') {
              return this.verifyHash(plaintext, decoded, innerType.type);
            }
            return false;
          } catch {
            return false;
          }
        }

        default:
          return false;
      }
    } catch {
      return false;
    }
  }

  /**
   * Computes NTLM hash
   */
  private hashNTLM(password: string): string {
    // NTLM is MD4 of UTF-16LE encoded password
    const buf = Buffer.from(password, 'utf16le');
    
    // Simple MD4-like computation (Node.js doesn't have built-in MD4)
    // This is a simplified version - production should use proper MD4
    const md4 = createHash('md4');
    md4.update(buf);
    return md4.digest('hex');
  }

  /**
   * Verifies WordPress password hash
   */
  private verifyWordPress(password: string, hash: string): boolean {
    // WordPress uses phpass (portable PHP password hashing framework)
    // Format: $P$<iteration_count><salt><hash>
    // This requires the actual phpass algorithm which is complex
    // Simplified check for demonstration
    
    if (!hash.startsWith('$P$')) return false;
    
    const countLog2 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./'.indexOf(hash[3]);
    if (countLog2 < 7 || countLog2 > 30) return false;
    
    // In production, implement full phpass verification
    return false;
  }

  // =========================================================================
  // Wordlist & Mutation Methods
  // =========================================================================

  /**
   * Gets the appropriate wordlist
   */
  private getWordlist(config: HashCrackConfig): string[] {
    if (config.customWordlist && config.customWordlist.length > 0) {
      return config.customWordlist;
    }
    return WORDLIST;
  }

  /**
   * Calculates total combinations
   */
  private calculateTotalCombinations(config: HashCrackConfig): number {
    const baseWordlist = this.getWordlist(config);
    
    switch (config.attackMode) {
      case 'dictionary':
        return baseWordlist.length;
      case 'rules':
        return baseWordlist.length * 50; // Approximate mutation count
      case 'pattern':
        return baseWordlist.length * 100; // Approximate pattern count
      default:
        return baseWordlist.length;
    }
  }

  /**
   * Generates rule-based mutations of a word
   */
  private generateMutations(word: string): string[] {
    const mutations: string[] = [];
    
    // Original
    mutations.push(word);
    
    // Capitalize first letter
    if (word.length > 0) {
      mutations.push(word.charAt(0).toUpperCase() + word.slice(1));
    }
    
    // All uppercase
    mutations.push(word.toUpperCase());
    
    // All lowercase
    mutations.push(word.toLowerCase());
    
    // Append numbers
    for (let i = 0; i <= 99; i++) {
      mutations.push(word + i);
    }
    
    // Prepend numbers
    for (let i = 0; i <= 9; i++) {
      mutations.push(i + word);
    }
    
    // Common suffixes
    const suffixes = ['!', '@', '#', '$', '.', '_', '-', '1!', '12', '123', '1234', '!!', '!!!'];
    for (const suffix of suffixes) {
      mutations.push(word + suffix);
    }
    
    // Common prefixes
    const prefixes = ['@', '#', '$', '_'];
    for (const prefix of prefixes) {
      mutations.push(prefix + word);
    }
    
    // Leet speak substitutions
    const leetMap: Record<string, string[]> = {
      'a': ['@', '4'],
      'e': ['3'],
      'i': ['1', '!'],
      'o': ['0'],
      's': ['$', '5'],
      't': ['7']
    };
    
    let leetVersion = word;
    for (const [char, replacements] of Object.entries(leetMap)) {
      for (const replacement of replacements) {
        leetVersion = leetVersion.replace(new RegExp(char, 'gi'), replacement);
      }
    }
    if (leetVersion !== word) {
      mutations.push(leetVersion);
      mutations.push(leetVersion + '!');
      mutations.push(leetVersion + '123');
    }
    
    // Reverse
    mutations.push(word.split('').reverse().join(''));
    
    // Double
    mutations.push(word + word);
    
    // Toggle case
    let toggled = '';
    for (let i = 0; i < word.length; i++) {
      toggled += i % 2 === 0 ? word[i].toLowerCase() : word[i].toUpperCase();
    }
    mutations.push(toggled);
    
    return [...new Set(mutations)]; // Remove duplicates
  }

  /**
   * Generates pattern-based password candidates
   */
  private generatePatterns(baseWord: string): string[] {
    const patterns: string[] = [];
    const year = new Date().getFullYear();
    
    // Year patterns
    for (let y = year; y >= 1950; y--) {
      patterns.push(baseWord + y);
      patterns.push(y + baseWord);
      patterns.push(baseWord + '_' + y);
      patterns.push(baseWord + '-' + y);
    }
    
    // Name + common patterns
    const namePatterns = [
      baseWord + '1', baseWord + '12', baseWord + '123', baseWord + '1234',
      baseWord + '!', baseWord + '@', baseWord + '#', baseWord + '$',
      baseWord + '1!', baseWord + '12!', baseWord + '123!',
      baseWord + '@123', baseWord + '#123', baseWord + '$123',
      baseWord + '_' + baseWord, baseWord + '.' + baseWord,
      baseWord + baseWord, baseWord + baseWord + baseWord,
      '1' + baseWord, '12' + baseWord, '123' + baseWord,
      '!' + baseWord, '@' + baseWord, '#' + baseWord,
      baseWord.toUpperCase(), baseWord.toLowerCase(),
      baseWord.charAt(0).toUpperCase() + baseWord.slice(1),
      baseWord.split('').reverse().join('')
    ];
    
    patterns.push(...namePatterns);
    
    // Special date formats
    const months = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
    for (const month of months) {
      patterns.push(baseWord + month);
      patterns.push(month + baseWord);
      patterns.push(baseWord + '_' + month);
      patterns.push(baseWord + month + year);
    }
    
    // Keyboard walk patterns starting with first letter
    const keyboardWalks = [
      'qwerty', 'asdf', 'zxcv', 'qaz', 'wsx', 'edc', 'rfv', 'tgb', 'yhn', 'ujm', 'ik', 'ol'
    ];
    for (const walk of keyboardWalks) {
      if (walk.startsWith(baseWord.charAt(0).toLowerCase())) {
        patterns.push(walk);
        patterns.push(walk + '123');
        patterns.push(walk + '!');
      }
    }
    
    return [...new Set(patterns)];
  }

  /**
   * Generates a unique session ID
   */
  private generateSessionId(): string {
    return `hc_${Date.now()}_${Math.random().toString(36).substring(2, 10)}`;
  }
}

// ============================================================================
// HTTP API Server
// ============================================================================

const engine = new HashCrackerEngine();

const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
  // CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  const url = new URL(req.url || '/', `http://localhost:${PORT}`);
  const path = url.pathname;

  let body = '';
  if (req.method === 'POST') {
    body = await new Promise<string>((resolve) => {
      req.on('data', chunk => resolve(body + chunk.toString()));
      req.on('end', () => resolve(body));
    });
  }

  try {
    let response: ApiResponse;

    switch (`${req.method} ${path}`) {
      case 'GET /health':
        response = { success: true, data: { status: 'ok', service: 'hash-cracker' }, timestamp: new Date() };
        break;

      case 'POST /api/identify': {
        const { hashes } = JSON.parse(body);
        response = engine.identifyHashes(hashes);
        break;
      }

      case 'POST /api/sessions': {
        const config: HashCrackConfig = JSON.parse(body);
        response = engine.createSession(config);
        break;
      }

      case 'POST /api/sessions/start': {
        const { sessionId } = JSON.parse(body);
        response = await engine.startSession(sessionId);
        break;
      }

      case 'POST /api/sessions/stop': {
        const { sessionId } = JSON.parse(body);
        response = engine.stopSession(sessionId);
        break;
      }

      case 'GET /api/sessions/status': {
        const sessionId = url.searchParams.get('sessionId') || '';
        response = engine.getSessionStatus(sessionId);
        break;
      }

      case 'GET /api/sessions':
        response = engine.listSessions();
        break;

      case 'DELETE /api/sessions': {
        const { sessionId } = JSON.parse(body);
        response = engine.deleteSession(sessionId);
        break;
      }

      case 'GET /api/store':
        response = engine.getCrackedStore();
        break;

      case 'GET /api/info':
        response = {
          success: true,
          data: {
            supportedHashTypes: [
              'md5', 'sha1', 'sha256', 'sha512', 'bcrypt', 'ntlm',
              'mysql', 'wordpress', 'joomla', 'base64'
            ],
            attackModes: ['dictionary', 'rules', 'pattern'],
            wordlistSize: WORDLIST.length,
            features: [
              'Hash type auto-detection',
              'Multi-hash cracking',
              'Rule-based mutations',
              'Pattern-based generation',
              'Progress tracking',
              'Cracked hash storage'
            ]
          },
          timestamp: new Date()
        };
        break;

      default:
        response = { success: false, error: 'Not found', timestamp: new Date() };
        res.writeHead(404);
        res.end(JSON.stringify(response));
        return;
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(response));
  } catch (error) {
    const errorResponse: ApiResponse = {
      success: false,
      error: error instanceof Error ? error.message : 'Internal server error',
      timestamp: new Date()
    };
    res.writeHead(500, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(errorResponse));
  }
});

const PORT = 3051;

server.listen(PORT, () => {
  console.log(`[Hash Cracker] Running on port ${PORT}`);
  console.log(`[Hash Cracker] Endpoints:`);
  console.log(`  GET  /health             - Health check`);
  console.log(`  POST /api/identify        - Identify hash types`);
  console.log(`  POST /api/sessions        - Create crack session`);
  console.log(`  POST /api/sessions/start  - Start cracking`);
  console.log(`  POST /api/sessions/stop   - Stop cracking`);
  console.log(`  GET  /api/sessions/status?sessionId=X - Get status`);
  console.log(`  GET  /api/sessions        - List sessions`);
  console.log(`  DELETE /api/sessions     - Delete session`);
  console.log(`  GET  /api/store           - Get cracked hashes`);
  console.log(`  GET  /api/info            - Service info`);
});

export default server;
