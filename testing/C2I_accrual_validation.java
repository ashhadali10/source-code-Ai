package C2i_other;

import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Font;
import java.util.List;
import java.awt.Toolkit;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;

import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;

import utility.FormatClass;
import utility.GlobalClass;
import utility.MsgBox;
import utility.txtOnlyNumbers;

import java.awt.SystemColor;

public class C2I_accrual_validation extends JDialog {
	private JButton ivjbtnStart = null;
	IvjEventHandler ivjEventHandler = new IvjEventHandler();
	private JButton btnExit = null;
	private Connection cls_conn = null;
	private FormatClass cls_format_class = new FormatClass();
	private GlobalClass cls_globalclass = new GlobalClass();
	private String system_dateUI = null;
	private String tdate = "";
	private String cls_brn_cd = null;
	private String cls_sysdate = null;
	private String lcl_uid = "";
	private String lcl_pwd = "";
	private static String PATCH_EXPIRY_DATE_UI_DD_MM_YYYY = "";
	private static String[] cls_mainargs = null;
	private DefaultListModel ivjdlmMsg = null;
	private SimpleDateFormat simpleDateFormatUI = new SimpleDateFormat("dd-MM-yyyy");
	private Statement cls_stmt = null;
	private JDialog ivjjdlgMsg = null;
	private JList ivjJList1 = null;
	private JButton ivjcmdMsgOk = null;
	private JScrollPane ivjJScrollPane1 = null;
	private JPanel ivjJDialogContentPane1 = null;
	private static String patchName = "";
	boolean Success = true;
	private static final long serialVersionUID = 1L;
	C2I_Setup_Class setupClass = new C2I_Setup_Class();

	private txtOnlyNumbers conv_Brn = null;

	public C2I_accrual_validation() {
		getContentPane().setBackground(SystemColor.activeCaption);
		getContentPane().setLayout(null);

		// getContentPane().add(this.btnExit);

		JPanel panel = new JPanel();
		panel.setBackground(SystemColor.activeCaption);
		// panel.setBackground(new Color(211, 211, 211));
		panel.setBounds(10, 59, 387, 33);
		getContentPane().add(panel);
		panel.setLayout(null);
		panel.setBorder(new javax.swing.border.EtchedBorder());
		panel.add(getbtnStart());
		panel.add(getbtnExit());

		JLabel lblConventionalBranch = new JLabel("Conventional branch");
		lblConventionalBranch.setFont(new Font("sansserif", 0, 13));
		lblConventionalBranch.setBounds(61, 25, 125, 23);
		getContentPane().add(lblConventionalBranch);

		getContentPane().add(getConv_Branch());

		PATCH_EXPIRY_DATE_UI_DD_MM_YYYY = C2I_Setup_Class.patchExpiry;

		dbsetup_Initialize();
		initililize();
	}

	public C2I_accrual_validation(String conv_brn) {
		this();
		getConv_Branch().setText(String.valueOf(Integer.parseInt(conv_brn)));
		try {
			setupClass.setBranchesToHeader(ivjbtnStart, conv_Brn, null, null, conv_brn, cls_conn);
		} catch (Exception e) {
			new MsgBox(e.getMessage());
		}
		getConv_Branch().setEnabled(false);
	}

	public void dbsetup_Initialize() {
		boolean lcl_typeII = true;
		try {
			Class.forName("COM.ibm.db2.jdbc.app.DB2Driver");
			try {
				this.system_dateUI = this.simpleDateFormatUI.format(Calendar.getInstance().getTime());

				String lp_uid = setupClass.getDecryptedValue("QVBQVVNFUg=="); // Decrypted APPUSER
				String lp_pwd_raw = "V2:<GLVWR1";
				String lp_pwd = FormatClass.getDecryptPsw_forConn(lp_uid, lp_pwd_raw).toLowerCase();
				lp_pwd = lp_pwd.substring(0, 8).toUpperCase();

				String sqlCredentials = "select user_id, password, digits(brn_cd) as brn_cd from connection_tl ";

				// Try-with-resources safely auto-closes temporary connection, statement, and
				// result set
				try (Connection lcl_tempconn = DriverManager.getConnection("jdbc:db2:AHABIBBR", lp_uid, lp_pwd);
						PreparedStatement pstmtCreds = lcl_tempconn.prepareStatement(sqlCredentials);
						ResultSet lcl_rs = pstmtCreds.executeQuery()) {

					if (lcl_rs.next()) {
						this.lcl_uid = lcl_rs.getString("user_id");
						this.lcl_pwd = FormatClass.getDecryptPsw_forConn(this.lcl_uid, lcl_rs.getString("password"))
								.toLowerCase();
					}
				} // Temporary resources are explicitly and securely closed here

			} catch (Exception e) {
				e.printStackTrace();
				lcl_typeII = false;
			}

			if (lcl_typeII) {
				this.cls_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR", this.lcl_uid, this.lcl_pwd);
			} else {
				this.cls_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR");
			}

			this.cls_globalclass.cls_DBPwd = this.lcl_pwd;
			this.cls_globalclass.cls_conn = this.cls_conn;
			this.cls_globalclass.cls_connbr = this.cls_conn;
			this.cls_globalclass.cls_MULTI_BR_FIN_TR_ALLOWED = "N";
			this.cls_globalclass.cls_ACCESS_DORMANT_AC = "N";
			this.cls_globalclass.cls_ACCESS_DECEASED_AC = "N";
			this.cls_globalclass.cls_ACCESS_FROZEN_AC = "N";
			this.cls_globalclass.cls_ACCESS_CLASSIFED_AC = "N";
			this.cls_globalclass.cls_ACCESS_MAN_LEDGER = "N";

			// Since createStatement is removed, global legacy statement fields are set to
			// null safely
			this.cls_stmt = null;
			this.cls_globalclass.cls_stmt = null;
			this.cls_globalclass.cls_stmtbr = null;

			// Query 1: Extract HASH_SEED_TL Data
			String sqlSeeds = "select seed1, seed2, seed3, seed11, seed12, seed13 from HASH_SEED_TL";
			try (PreparedStatement pstmt = cls_conn.prepareStatement(sqlSeeds);
					ResultSet lcl_rs = pstmt.executeQuery()) {
				if (lcl_rs.next()) {
					this.cls_globalclass.cls_SEED1 = lcl_rs.getInt("seed1");
					this.cls_globalclass.cls_SEED2 = lcl_rs.getInt("seed2");
					this.cls_globalclass.cls_SEED3 = lcl_rs.getInt("seed3");
					this.cls_globalclass.cls_SEED11 = lcl_rs.getInt("seed11");
					this.cls_globalclass.cls_SEED12 = lcl_rs.getInt("seed12");
					this.cls_globalclass.cls_SEED13 = lcl_rs.getInt("seed13");
				}
			} // Statement and ResultSet are closed right here automatically

			// Query 2: Metadata Verification for ACTBRN_TL
			String sqlSysCols = "select 'x' from sysibm.syscolumns where tbname = 'ACTBRN_TL' and tbcreator = 'DB2ADMIN'";
			try (PreparedStatement pstmt2 = cls_conn.prepareStatement(sqlSysCols);
					ResultSet lcl_rs = pstmt2.executeQuery()) {

				if (lcl_rs.next()) {
					// Nested Query 2a: Retrieve active branch configurations
					String sqlActBrn = "select digits(brn_cd) as brn_cd from actbrn_tl ";
					try (PreparedStatement pstmtBrn = cls_conn.prepareStatement(sqlActBrn);
							ResultSet lcl_rsBrn = pstmtBrn.executeQuery()) {
						if (lcl_rsBrn.next()) {
							this.cls_brn_cd = lcl_rsBrn.getString("brn_cd");
							this.cls_globalclass.cls_login_brncd = this.cls_brn_cd;
						}
					}

					// Nested Query 2b: Process baseline dates and validate patch expiration
					String sqlDateTl = "select tdate as tdate from date_tl ";
					try (PreparedStatement pstmtDate = cls_conn.prepareStatement(sqlDateTl);
							ResultSet lcl_rsDate = pstmtDate.executeQuery()) {
						if (lcl_rsDate.next()) {
							this.cls_sysdate = lcl_rsDate.getString("tdate");
							this.cls_globalclass.cls_sysdate = lcl_rsDate.getDate("tdate");
							if (this.cls_format_class.compDate(this.cls_format_class.DateFormatdb(this.cls_sysdate),
									PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) == 1) {
								new MsgBox("Patch is expired");
								System.exit(0);
							}
						}
					}
				}
			} // All resources for nested queries explicitly and safely closed here

			this.cls_globalclass.cls_login_brncd = this.cls_brn_cd;
			this.cls_globalclass.cls_login_bnkcd = "001";
			this.cls_globalclass.cls_terminalid = InetAddress.getLocalHost().getHostAddress();

			// Query 3: Refresh System Date Profile Tracking
			String sqlDateRefresh = "select tdate from date_tl ";
			try (PreparedStatement pstmtRefresh = cls_conn.prepareStatement(sqlDateRefresh);
					ResultSet lcl_rs = pstmtRefresh.executeQuery()) {
				if (lcl_rs.next()) {
					this.cls_sysdate = lcl_rs.getString("tdate");
					this.cls_globalclass.cls_sysdate = lcl_rs.getDate("tdate");
				}
			}

			this.cls_globalclass.cls_lclccycd = "586";

			// Query 4: Validate Target Application Version Reference
			String sqlVersion = "select 'x' from version_tl where appl_id = 5 ";
			try (PreparedStatement pstmtVersion = cls_conn.prepareStatement(sqlVersion);
					ResultSet lcl_rs = pstmtVersion.executeQuery()) {
				lcl_rs.next(); // Retained empty execution marker as structured in original codebase
			}

			getjdlgMsg();
			setupClass.checkConnection(cls_conn);
		} catch (Exception e) {
			System.exit(0);
		}
	}

	/*
	 * public void dbsetup_Initialize() { boolean lcl_typeII = true; try {
	 * Class.forName("COM.ibm.db2.jdbc.app.DB2Driver"); try { Connection
	 * lcl_tempconn = null; Statement lcl_tempstmt = null; this.system_dateUI =
	 * this.simpleDateFormatUI.format(Calendar.getInstance().getTime());
	 * 
	 * String lp_uid = setupClass.getDecryptedValue("QVBQVVNFUg=="); // Decrypted
	 * APPUSER String lp_pwd_raw = "V2:<GLVWR1"; String lp_pwd =
	 * FormatClass.getDecryptPsw_forConn(lp_uid, lp_pwd_raw).toLowerCase(); lp_pwd =
	 * lp_pwd.substring(0, 8).toUpperCase();
	 * 
	 * lcl_tempconn = DriverManager.getConnection("jdbc:db2:AHABIBBR", lp_uid,
	 * lp_pwd);
	 * 
	 * lcl_tempstmt = lcl_tempconn.createStatement();
	 * 
	 * PreparedStatement pstmt = lcl_tempconn
	 * .prepareStatement("select  user_id, password, digits(brn_cd) as brn_cd from connection_tl "
	 * ); ResultSet lcl_rs = pstmt.executeQuery(); if (lcl_rs.next()) { this.lcl_uid
	 * = lcl_rs.getString("user_id"); this.lcl_pwd = FormatClass
	 * .getDecryptPsw_forConn(this.lcl_uid, new
	 * String(lcl_rs.getString("password"))) .toLowerCase(); } } catch (Exception e)
	 * { e.printStackTrace(); lcl_typeII = false; }
	 * 
	 * if (lcl_typeII) this.cls_conn =
	 * DriverManager.getConnection("jdbc:db2:AHABIBBR", this.lcl_uid, this.lcl_pwd);
	 * else { this.cls_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR"); }
	 * 
	 * this.cls_globalclass.cls_DBPwd = this.lcl_pwd; this.cls_globalclass.cls_conn
	 * = this.cls_conn; this.cls_globalclass.cls_connbr = this.cls_conn;
	 * this.cls_globalclass.cls_MULTI_BR_FIN_TR_ALLOWED = "N";
	 * this.cls_globalclass.cls_ACCESS_DORMANT_AC = "N";
	 * this.cls_globalclass.cls_ACCESS_DECEASED_AC = "N";
	 * this.cls_globalclass.cls_ACCESS_FROZEN_AC = "N";
	 * this.cls_globalclass.cls_ACCESS_CLASSIFED_AC = "N";
	 * this.cls_globalclass.cls_ACCESS_MAN_LEDGER = "N";
	 * 
	 * this.cls_stmt = this.cls_conn.createStatement();
	 * this.cls_globalclass.cls_stmt = this.cls_stmt;
	 * this.cls_globalclass.cls_stmtbr = this.cls_stmt;
	 * 
	 * PreparedStatement pstmt =
	 * cls_conn.prepareStatement("select * from HASH_SEED_TL"); ResultSet lcl_rs =
	 * pstmt.executeQuery(); if (lcl_rs.next()) { this.cls_globalclass.cls_SEED1 =
	 * lcl_rs.getInt("seed1"); this.cls_globalclass.cls_SEED2 =
	 * lcl_rs.getInt("seed2"); this.cls_globalclass.cls_SEED3 =
	 * lcl_rs.getInt("seed3"); this.cls_globalclass.cls_SEED11 =
	 * lcl_rs.getInt("seed11"); this.cls_globalclass.cls_SEED12 =
	 * lcl_rs.getInt("seed12"); this.cls_globalclass.cls_SEED13 =
	 * lcl_rs.getInt("seed13"); }
	 * 
	 * PreparedStatement pstmt2 = cls_conn.prepareStatement(
	 * "select  'x' from sysibm.syscolumns where tbname = 'ACTBRN_TL'  and tbcreator = 'DB2ADMIN'"
	 * ); lcl_rs = pstmt2.executeQuery(); if (lcl_rs.next()) {
	 * 
	 * lcl_rs =
	 * cls_conn.prepareStatement("select digits(brn_cd) as brn_cd from actbrn_tl ").
	 * executeQuery(); if (lcl_rs.next()) { this.cls_brn_cd =
	 * lcl_rs.getString("brn_cd"); this.cls_globalclass.cls_login_brncd =
	 * this.cls_brn_cd; }
	 * 
	 * lcl_rs = cls_conn.prepareStatement("select tdate as tdate  from date_tl ").
	 * executeQuery(); if (lcl_rs.next()) { this.cls_sysdate =
	 * lcl_rs.getString("tdate"); this.cls_globalclass.cls_sysdate =
	 * lcl_rs.getDate("tdate"); if
	 * (this.cls_format_class.compDate(this.cls_format_class.DateFormatdb(this.
	 * cls_sysdate), PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) == 1) { new
	 * MsgBox("Patch is expired"); System.exit(0); } } }
	 * 
	 * this.cls_globalclass.cls_login_brncd = this.cls_brn_cd;
	 * this.cls_globalclass.cls_login_bnkcd = "001";
	 * this.cls_globalclass.cls_terminalid =
	 * InetAddress.getLocalHost().getHostAddress();
	 * 
	 * lcl_rs =
	 * cls_conn.prepareStatement("select tdate   from date_tl ").executeQuery();
	 * 
	 * if (lcl_rs.next()) { this.cls_sysdate = lcl_rs.getString("tdate");
	 * this.cls_globalclass.cls_sysdate = lcl_rs.getDate("tdate"); }
	 * this.cls_globalclass.cls_lclccycd = "586"; lcl_rs =
	 * cls_conn.prepareStatement("select 'x' from version_tl where appl_id = 5 ").
	 * executeQuery(); lcl_rs.next();
	 * 
	 * getjdlgMsg(); setupClass.checkConnection(cls_conn); } catch (Exception e) {
	 * System.exit(0); } }
	 */

	private void initililize() {
		setName("General Util");
		setResizable(false);
		setDefaultCloseOperation(2);
		setSize(423, 137);
		setModal(true);
		setTitle("Accrual Validation - CONVENTIONAL TO ISLAMIC");

		Dimension objDimension = Toolkit.getDefaultToolkit().getScreenSize();
		int iCoordX = (objDimension.width - getWidth()) / 2;
		int iCoordY = (objDimension.height - getHeight()) / 2;
		setLocation(iCoordX, iCoordY);

		getJList1().setModel(getdlmMsg());

		getbtnStart().addActionListener(this.ivjEventHandler);
		getcmdMsgOk().addActionListener(this.ivjEventHandler);
	}

	private JList getJList1() {
		if (this.ivjJList1 == null) {
			try {
				this.ivjJList1 = new JList();
				this.ivjJList1.setName("JList1");
				this.ivjJList1.setBounds(0, 0, 160, 120);
			} catch (Throwable ivjExc) {
				handleException(ivjExc);
			}
		}
		return this.ivjJList1;
	}

	private void connEtoC01(ActionEvent arg1) {
		try {
			btnStart_ActionPerformed(arg1);
		} catch (Throwable ivjExc) {
			handleException(ivjExc);
		}
	}

	private void handleException(Throwable ivjExc) {
	}

	private JButton getbtnStart() {
		if (this.ivjbtnStart == null) {
			try {
				this.ivjbtnStart = new JButton();
				this.ivjbtnStart.setBounds(50, 4, 106, 25);
				this.ivjbtnStart.setName("ivjbtnStart");
				this.ivjbtnStart.setFont(new Font("sansserif", 0, 12));
				this.ivjbtnStart.setText("Proceed");
				this.ivjbtnStart.setEnabled(false);
			} catch (Throwable ivjExc) {
				handleException(ivjExc);
			}
		}
		return this.ivjbtnStart;
	}

	private JButton getbtnExit() {
		if (this.btnExit == null) {
			try {
				this.btnExit = new JButton();
				this.btnExit.setBounds(230, 4, 75, 25);
				this.btnExit.setName("ivjbtnExit");
				this.btnExit.setFont(new Font("sansserif", 0, 12));
				this.btnExit.setText("Exit");
				this.btnExit.setVisible(true);

				this.btnExit.addActionListener(new ActionListener() {
					public void actionPerformed(ActionEvent arg0) {
						dispose();
					}
				});
			} catch (Throwable ivjExc) {
				handleException(ivjExc);
			}
		}
		return this.btnExit;
	}

	public void btnStart_ActionPerformed(ActionEvent actionEvent) {
		try {
			getbtnStart().setEnabled(false);
			this.btnExit.setEnabled(false);

			Thread pgrThread = new PgrsBar();
			pgrThread.start();
		} catch (Exception e) {
			new MsgBox("Error in cmd_Start" + e);
			return;
		}
	}

	public void call_process() {
		try {
			callMethod();
			this.cls_format_class.setCenter(this.ivjjdlgMsg);
			if (this.ivjdlmMsg.isEmpty() == false) {
				this.ivjjdlgMsg.setVisible(true);
			}
		} catch (Exception e) {
			try {
				this.cls_conn.rollback();
			} catch (Exception localException1) {
			}
			new MsgBox("Call Process: " + e.getMessage());

			getbtnStart().setEnabled(true);
			this.btnExit.setEnabled(true);
			setCursor(new Cursor(0));
		} finally {
			conv_Brn.setText("");
			getbtnStart().setEnabled(false);
			this.btnExit.setEnabled(true);
		}
	}

	public Connection getConnection(String brn_cd) {
		try {
			boolean lcl_typeII = true;
			Connection lcl_conn = null;
			Class.forName("COM.ibm.db2.jdbc.app.DB2Driver");
			try {
				Connection lcl_tempconn = null;
				Statement lcl_tempstmt = null;

				if (this.cls_format_class.compDate(this.system_dateUI, PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) < 1) {

					// lcl_tempconn = DriverManager.getConnection("jdbc:db2:CD" + brn_cd, "APPUSER",
					// "APPUSER2");

					String lp_uid = setupClass.getDecryptedValue("QVBQVVNFUg=="); // Decrypted APPUSER
					String lp_pwd_raw = "V2:<GLVWR1";
					String lp_pwd = FormatClass.getDecryptPsw_forConn(lp_uid, lp_pwd_raw).toLowerCase();
					lp_pwd = lp_pwd.substring(0, 8).toUpperCase();

					lcl_tempconn = DriverManager.getConnection("jdbc:db2:CD" + brn_cd, lp_uid, lp_pwd);

				} else {
					new MsgBox("Patch is expired");
					System.exit(0);
				}

//        lcl_tempstmt = lcl_tempconn.createStatement();
				PreparedStatement pstmt = lcl_tempconn
						.prepareStatement("select  user_id, password, digits(brn_cd) as brn_cd from connection_tl ");
				ResultSet lcl_rs = pstmt.executeQuery();
				if (lcl_rs.next()) {
					this.lcl_uid = lcl_rs.getString("user_id");
					this.lcl_pwd = FormatClass
							.getDecryptPsw_forConn(this.lcl_uid, new String(lcl_rs.getString("password")))
							.toLowerCase();
				}
			} catch (Exception e) {
				lcl_typeII = false;
			}

			if (lcl_typeII)
				lcl_conn = DriverManager.getConnection("jdbc:db2:CD" + brn_cd, this.lcl_uid, this.lcl_pwd);
			else {
				lcl_conn = DriverManager.getConnection("jdbc:db2:CD" + brn_cd);
			}

			this.cls_globalclass.cls_conn = lcl_conn;
			this.cls_globalclass.cls_connbr = this.cls_globalclass.cls_conn;
			this.cls_globalclass.cls_MULTI_BR_FIN_TR_ALLOWED = "N";
			this.cls_globalclass.cls_ACCESS_DORMANT_AC = "N";
			this.cls_globalclass.cls_ACCESS_DECEASED_AC = "N";
			this.cls_globalclass.cls_ACCESS_FROZEN_AC = "N";
			this.cls_globalclass.cls_ACCESS_CLASSIFED_AC = "N";
			this.cls_globalclass.cls_ACCESS_MAN_LEDGER = "N";

			ResultSet lcl_rs = cls_conn
					.prepareStatement("select digits(brn_cd) as brn_cd ,tdate from date_tl where brn_cd=" + brn_cd)
					.executeQuery();

			// ResultSet lcl_rs = lcl_conn.createStatement().executeQuery();
			if (lcl_rs.next()) {
				this.cls_globalclass.cls_sysdate = lcl_rs.getDate("tdate");
				this.cls_brn_cd = lcl_rs.getString("brn_cd");
				this.cls_globalclass.cls_login_brncd = lcl_rs.getString("brn_cd");
				if (this.cls_format_class.compDate(
						this.cls_format_class.DateFormatdb(this.cls_globalclass.cls_sysdate.toString()),
						PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) == 1) {
					new MsgBox("Patch is expired");
					System.exit(0);
				}
			}
			return lcl_conn;
		} catch (Exception localException1) {
		}
		return null;
	}

	public static void main(String[] args) {
		cls_mainargs = args;
		C2I_accrual_validation objutl = new C2I_accrual_validation();
		objutl.setVisible(true);
	}

	public void doWrite(String lcl_str, FileOutputStream flstrm) throws IOException {
		int lcl_len = lcl_str.length();
		byte[] lcl_byte = new byte[lcl_len];
		for (int i = 0; i < lcl_len; i++) {
			lcl_byte[i] = (byte) lcl_str.charAt(i);
		}
		flstrm.write(lcl_byte);
		flstrm.write(10);
	}

	public void update_QryLogTl(String query, String patch_name, String lcl_brncd, String brn_tdate) throws Exception {
		try {
			/*
			 * Statement lcl_stmtqry = cls_conn.createStatement();
			 * 
			 * lcl_stmtqry.
			 * executeUpdate("insert into C2I_QRY_LOG_TL (brn_cd,POST_DT,POST_TIME,QUERY,TERMINAL_ID,Patch_name,windows_id) values("
			 * +lcl_brncd+",current date,current time,'"+cls_format_class.replace(query)+
			 * "','"+java.net.InetAddress.getLocalHost().getHostAddress()+"'"
			 * +",'"+cls_format_class.replace(patch_name)+"','"+System.getProperty(
			 * "user.name")+"' )");
			 * 
			 * lcl_stmtqry.close();
			 */

			String sql = "INSERT INTO C2I_QRY_LOG_TL (brn_cd, POST_DT, POST_TIME, QUERY, TERMINAL_ID, Patch_name, windows_id) "
					+ "VALUES (?, CURRENT DATE, CURRENT TIME, ?, ?, ?, ?)";

			try (PreparedStatement pstmt = cls_conn.prepareStatement(sql)) {
				pstmt.setString(1, lcl_brncd);
				pstmt.setString(2, query); // No need for manual replacing/escaping with PreparedStatement
				pstmt.setString(3, java.net.InetAddress.getLocalHost().getHostAddress());
				pstmt.setString(4, patch_name);
				pstmt.setString(5, System.getProperty("user.name"));

				pstmt.executeUpdate();
			} catch (Exception e) {
				// Handle or throw exception
				e.printStackTrace();
			}

		} catch (Exception e) {
			System.out.println(query);
			throw new SQLException("update_QryLogTl:" + e);
		}
		return;
	}

	private JDialog getjdlgMsg() {
		if (this.ivjjdlgMsg == null) {
			try {
				this.ivjjdlgMsg = new JDialog();
				this.ivjjdlgMsg.setName("jdlgMsg");
				this.ivjjdlgMsg.setDefaultCloseOperation(2);
				this.ivjjdlgMsg.setTitle("Messages");
				this.ivjjdlgMsg.setBounds(141, 310, 508, 231);
				this.ivjjdlgMsg.setModal(true);
				this.ivjjdlgMsg.setResizable(false);
				getjdlgMsg().setContentPane(getJDialogContentPane1());
			} catch (Throwable ivjExc) {
				handleException(ivjExc);
			}
		}
		return this.ivjjdlgMsg;
	}

	private JScrollPane getJScrollPane1() {
		if (this.ivjJScrollPane1 == null) {
			try {
				this.ivjJScrollPane1 = new JScrollPane();
				this.ivjJScrollPane1.setName("JScrollPane1");
				this.ivjJScrollPane1.setBounds(46, 17, 424, 118);
				getJScrollPane1().setViewportView(getJList1());
			} catch (Throwable ivjExc) {
				handleException(ivjExc);
			}
		}
		return this.ivjJScrollPane1;
	}

	private JPanel getJDialogContentPane1() {
		if (this.ivjJDialogContentPane1 == null) {
			try {
				this.ivjJDialogContentPane1 = new JPanel();
				this.ivjJDialogContentPane1.setName("JDialogContentPane1");
				this.ivjJDialogContentPane1.setLayout(null);
				getJDialogContentPane1().add(getJScrollPane1(), getJScrollPane1().getName());
				getJDialogContentPane1().add(getcmdMsgOk(), getcmdMsgOk().getName());
			} catch (Throwable ivjExc) {
				handleException(ivjExc);
			}
		}
		return this.ivjJDialogContentPane1;
	}

	private JButton getcmdMsgOk() {
		if (this.ivjcmdMsgOk == null) {
			try {
				this.ivjcmdMsgOk = new JButton();
				this.ivjcmdMsgOk.setName("cmdMsgOk");
				this.ivjcmdMsgOk.setText("OK");
				this.ivjcmdMsgOk.setBounds(218, 150, 85, 25);
			} catch (Throwable ivjExc) {
				handleException(ivjExc);
			}
		}
		return this.ivjcmdMsgOk;
	}

	private DefaultListModel getdlmMsg() {
		if (this.ivjdlmMsg == null) {
			try {
				this.ivjdlmMsg = new DefaultListModel();
			} catch (Throwable ivjExc) {
				handleException(ivjExc);
			}
		}
		return this.ivjdlmMsg;
	}

	private void callMethod() {
		FileOutputStream fout_details = null;
		String file_name = "";
		String folder_name = "";
		// int conv_brn = 0;

		String conv_brn = null;

		try {
			this.ivjdlmMsg.clear();
			patchName = "ACCVLDTN";

			// conv_brn = Integer.parseInt(conv_Brn.getText().toString());

			conv_brn = cls_format_class.lPad(String.valueOf(conv_Brn.getText()), 4, "0");

			if (setupClass.checkBranchEOD(String.valueOf(conv_brn), "0", cls_conn) == false) {
				new MsgBox("Branch-" + conv_brn + ": EOD of Branch is not Executed.");
				return;
			}

			if (setupClass.inExecution(String.valueOf(conv_brn), cls_conn, patchName) == true) {
				new MsgBox("Patch in Execution. Try Again Later");
				return;
			}

			file_name = setupClass.getDirectoryPath(String.valueOf(conv_brn), "error", "validateAccrual");
			fout_details = new FileOutputStream(file_name, false);

			setupClass.changeStatus(String.valueOf(conv_brn), "N", cls_conn, patchName);
			getBranchData(String.valueOf(conv_brn));

			if (this.Success) {
				setupClass.changeStatus(String.valueOf(conv_brn), "Y", cls_conn, patchName);
			} else {
				setupClass.changeStatus(String.valueOf(conv_brn), "N", cls_conn, patchName);
			}

			// conv_Brn.setText("");

		} catch (Exception e) {
			try {
				setupClass.doWrite("Final Exception : " + e, fout_details);
				if (this.cls_conn != null) {
					this.cls_conn.rollback();
				}
			} catch (Exception X) {
				e.printStackTrace();
			}

			try {
				setupClass.changeStatus(String.valueOf(conv_brn), "N", cls_conn, patchName);
			} catch (Exception e1) {
				e1.printStackTrace();
			}
			this.ivjdlmMsg.addElement("Patch Execution Failed. You can see the exceptions file in " + file_name);
		} finally {
			try {
				if (fout_details != null) {
					fout_details.close();
				}

			} catch (Exception e) {
				e.printStackTrace();
			}

		}
	}

	class IvjEventHandler implements ActionListener {
		IvjEventHandler() {
		}

		public void actionPerformed(ActionEvent e) {
			if (e.getSource() == C2I_accrual_validation.this.getbtnStart())
				C2I_accrual_validation.this.connEtoC01(e);
			if (e.getSource() == C2I_accrual_validation.this.getcmdMsgOk())
				C2I_accrual_validation.this.getjdlgMsg().dispose();
		}
	}

	class PgrsBar extends Thread {
		PgrsBar() {
		}

		public void run() {
			C2I_accrual_validation.this.call_process();
		}
	}

	private void getBranchData(String conv_brn) throws Exception {
		try {
			String srcFile = setupClass.getReportDirectoryPath(conv_brn, "report", "Account_profit_posting_rpt", "csv");

			// 1. Define the SQL template with ? placeholders for every branch code filter
			String dealQry = " SELECT digits(A.BRN_CD)||''||digits(A.AC_TYPE)||''||digits(A.CUST_NO)||''||digits(A.RUN_NO)||''||A.CHK_DIGT AS ACCOUNTS, A.AC_TITLE AS TITLE, A.IN_ACR_C AS ACCRUAL, "
					+ " 'CASA ACCOUNTS' AS TYPE, '' AS DEAL_INFO FROM ACCOUNT_TL A, C2I_BRANCH_MAP_CUST_TL B WHERE A.BRN_CD = B.CONV_BRN_CD AND A.AC_TYPE = B.CONV_AC_TYPE AND A.CUST_NO = B.CONV_CUST_NO AND  "
					+ " A.RUN_NO = B.CONV_RUN_NO AND A.CHK_DIGT = B.CONV_CHK_DIGT AND A.BRN_CD = ? " // Parameter 1
					+ " AND A.IN_ACR_C <> 0  AND B.OPTION = 1  "
					// + " AND A.AC_TYPE NOT IN
					// (721,729,760,761,762,763,764,1185,1277,1484,1713,705,707,706,88,1936,811,812,813)
					// "
					+ " AND A.AC_TYPE NOT IN (SELECT PRODUCT FROM C2I_LOAN_PRODUCT_TL) " + " UNION ALL "
					+ " SELECT digits(A.BRN_CD)||''||digits(A.AC_TYPE)||''||digits(A.CUST_NO)||''||digits(A.RUN_NO)||''||A.CHK_DIGT AS ACCOUNTS, A.AC_TITLE AS TITLE, A.IN_ACR_D AS ACCRUAL, "
					+ " 'CASA ACCOUNTS' AS TYPE, '' AS DEAL_INFO FROM ACCOUNT_TL A, C2I_BRANCH_MAP_CUST_TL B WHERE A.BRN_CD = B.CONV_BRN_CD AND A.AC_TYPE = B.CONV_AC_TYPE AND A.CUST_NO = B.CONV_CUST_NO AND  "
					+ " A.RUN_NO = B.CONV_RUN_NO AND A.CHK_DIGT = B.CONV_CHK_DIGT AND A.BRN_CD = ? " // Parameter 2
					+ " AND A.IN_ACR_D <> 0  AND B.OPTION = 1  "
					// + " AND A.AC_TYPE NOT IN
					// (721,729,760,761,762,763,764,1185,1277,1484,1713,705,707,706,88,1936,811,812,813)
					// "
					+ " AND A.AC_TYPE NOT IN (SELECT PRODUCT FROM C2I_LOAN_PRODUCT_TL) " + " UNION ALL "
					+ " SELECT digits(A.BRN_CD)||''||digits(A.AC_TYPE)||''||digits(A.CUST_NO)||''||digits(A.RUN_NO)||''||A.CHK_DIGT AS ACCOUNTS, A.AC_NAME AS TITLE, A.ACCR_AMT AS ACCRUAL,  "
					+ " 'DEPOSIT ACCOUNTS' AS TYPE, '' AS DEAL_INFO FROM TERM_DEPO_AC_TL A, C2I_BRANCH_MAP_CUST_TL B WHERE A.BRN_CD = B.CONV_BRN_CD AND A.AC_TYPE = B.CONV_AC_TYPE AND A.CUST_NO = B.CONV_CUST_NO AND  "
					+ " A.RUN_NO = B.CONV_RUN_NO AND A.CHK_DIGT = B.CONV_CHK_DIGT AND A.BRN_CD = ? " // Parameter 3
					+ " AND A.ACCR_AMT <> 0 AND B.OPTION = 1  "
					// + " AND A.AC_TYPE NOT IN
					// (721,729,760,761,762,763,764,1185,1277,1484,1713,705,707,706,88,1936,811,812,813)
					// "
					+ " AND A.AC_TYPE NOT IN (SELECT PRODUCT FROM C2I_LOAN_PRODUCT_TL) " + " UNION ALL "
					+ " SELECT digits(A.BRN_CD)||''||digits(A.AC_TYPE)||''||digits(A.CUST_NO)||''||digits(A.RUN_NO)||''||A.CHK_DIGT AS ACCOUNTS, A.BENEF_NAME AS TITLE, A.ACCR_AMT AS ACCRUAL,  "
					+ " 'DEALS' AS TYPE, A.DEAL_NO||'/'||A.RECEIPT_NO AS DEAL_INFO FROM DEAL_TL A, C2I_BRANCH_MAP_CUST_TL B WHERE A.BRN_CD = B.CONV_BRN_CD AND A.AC_TYPE = B.CONV_AC_TYPE AND A.CUST_NO = B.CONV_CUST_NO AND  "
					+ " A.RUN_NO = B.CONV_RUN_NO AND A.CHK_DIGT = B.CONV_CHK_DIGT AND A.BRN_CD = ? " // Parameter 4
					+ " AND A.DEAL_STS IN ('A','R','Z') AND A.ACCR_AMT <> 0 AND B.OPTION = 1  "
					// + " AND A.AC_TYPE NOT IN
					// (721,729,760,761,762,763,764,1185,1277,1484,1713,705,707,706,88,1936,811,812,813)
					// "
					+ " AND A.AC_TYPE NOT IN (SELECT PRODUCT FROM C2I_LOAN_PRODUCT_TL) " + " UNION ALL "
					+ " SELECT A.IDEN||'-'||digits(A.MAIN_HD)||'-'||digits(A.SUB_HD_1)||'-'||digits(A.SUB_HD_2)||'-'||digits(A.RUN_NO) AS ACCOUNTS, A.AC_NAME AS TITLE, A.ACCR_IN AS ACCRUAL, "
					+ " 'GL ACCOUNTS' AS TYPE, '' AS DEAL_INFO FROM GLSUB_TL A, GL_ACCR_TL B WHERE A.BRN_CD = ? " // Parameter
																													// 5
					+ " AND A.IDEN = 'L' AND A.MAIN_HD = 220 AND A.SUB_HD_1 = 31 AND A.SUB_HD_2 = 1 "
					+ " AND A.RUN_NO = 1000 AND A.IDEN = B.IDEN AND A.MAIN_HD = B.MAIN_HD AND A.SUB_HD_1 = B.SUB_HD_2 AND "
					+ " A.SUB_HD_2 = B.SUB_HD_2 AND A.RUN_NO = B.RUN_NO AND A.ACCR_IN <> 0 ";

			// 2. Prepare the statement and bind parameters sequentially
			try (PreparedStatement pstmt = cls_conn.prepareStatement(dealQry)) {
				pstmt.setString(1, conv_brn);
				pstmt.setString(2, conv_brn);
				pstmt.setString(3, conv_brn);
				pstmt.setString(4, conv_brn);
				pstmt.setString(5, conv_brn);

				System.out.println("(getBranchData) --> Executing Parameterized Union Query");

				// 3. Update writeToFile to handle the PreparedStatement results
				writeToFile(srcFile, pstmt, conv_brn);
				// writeToFile(srcFile, cls_conn, dealQry, conv_brn);
			}

			if (this.Success) {
				this.ivjdlmMsg.addElement("Branch-" + conv_brn + ": No Accruals Found Against the Branch");
				this.ivjdlmMsg.addElement("Patch Executed Successfully.");
			} else {
				this.ivjdlmMsg.addElement("Accrual Validation Report Generated. You can see the report in " + srcFile);
			}

		} catch (Exception e) {
			e.printStackTrace();
			this.ivjdlmMsg.addElement("Error in getBranchData(): " + e.getMessage());
			throw new Exception(e);
		}
	}

	public void writeToFile(String source, PreparedStatement pstmt, String branch) throws SQLException {
		String message = "";
		this.Success = false; // Default state

		// 1. Use try-with-resources for the FileOutputStream to ensure it closes
		try (FileOutputStream foutexcp = new FileOutputStream(source, false)) {

			// Write CSV Header
			foutexcp.write(("ACCOUNTS,TITLE,ACCRUAL,TYPE_OF_ACCOUNT,DEAL_INFORMATION" + "\n").getBytes());

			// 2. Execute the pre-bound statement and process results
			try (ResultSet result = pstmt.executeQuery()) {
				while (result.next()) {
					message = "Branch-" + branch + ": Accrual Found Against the Accounts";

					String row = result.getString("ACCOUNTS") + "," + result.getString("TITLE") + ","
							+ result.getString("ACCRUAL") + "," + result.getString("TYPE") + ","
							+ result.getString("DEAL_INFO") + "\n";

					foutexcp.write(row.getBytes());
				}
			}

			// 3. Set success flags based on findings
			if (!message.isEmpty()) {
				this.ivjdlmMsg.addElement(message);
				this.Success = false;
			} else {
				this.Success = true;
			}

		} catch (IOException ex) {
			this.Success = false;
			this.ivjdlmMsg.addElement("Unable to create/write to " + source + ": " + ex.getMessage());
		} catch (SQLException ex) {
			this.Success = false;
			this.ivjdlmMsg.addElement("Database error in writeToFile(): " + ex.getMessage());
			throw ex; // Re-throw to inform the caller
		}
	}

	/*
	 * private void getBranchData(String conv_brn) throws Exception {
	 * 
	 * try { String srcFile = setupClass.getReportDirectoryPath(conv_brn, "report",
	 * "Account_profit_posting_rpt", "csv");
	 * 
	 * String dealQry = "";
	 * 
	 * dealQry =
	 * " SELECT digits(A.BRN_CD)||''||digits(A.AC_TYPE)||''||digits(A.CUST_NO)||''||digits(A.RUN_NO)||''||A.CHK_DIGT AS ACCOUNTS, A.AC_TITLE AS TITLE, A.IN_ACR_C AS ACCRUAL, "
	 * +
	 * " 'CASA ACCOUNTS' AS TYPE, '' AS DEAL_INFO FROM ACCOUNT_TL A, C2I_BRANCH_MAP_CUST_TL B WHERE A.BRN_CD = B.CONV_BRN_CD AND A.AC_TYPE = B.CONV_AC_TYPE AND A.CUST_NO = B.CONV_CUST_NO AND  "
	 * +
	 * " A.RUN_NO = B.CONV_RUN_NO AND A.CHK_DIGT = B.CONV_CHK_DIGT AND A.BRN_CD = "
	 * + conv_brn +
	 * " AND A.IN_ACR_C <> 0  AND B.OPTION = 1  AND A.AC_TYPE NOT IN (721,729,760,761,762,763,764,1185,1277,1484,1713,705,707,706,88,1936,811,812,813) "
	 * + " UNION ALL " +
	 * " SELECT digits(A.BRN_CD)||''||digits(A.AC_TYPE)||''||digits(A.CUST_NO)||''||digits(A.RUN_NO)||''||A.CHK_DIGT AS ACCOUNTS, A.AC_TITLE AS TITLE, A.IN_ACR_D AS ACCRUAL, "
	 * +
	 * "'CASA ACCOUNTS' AS TYPE, '' AS DEAL_INFO FROM ACCOUNT_TL A, C2I_BRANCH_MAP_CUST_TL B WHERE A.BRN_CD = B.CONV_BRN_CD AND A.AC_TYPE = B.CONV_AC_TYPE AND A.CUST_NO = B.CONV_CUST_NO AND  "
	 * +
	 * " A.RUN_NO = B.CONV_RUN_NO AND A.CHK_DIGT = B.CONV_CHK_DIGT AND A.BRN_CD = "
	 * + conv_brn +
	 * " AND A.IN_ACR_D <> 0  AND B.OPTION = 1  AND A.AC_TYPE NOT IN (721,729,760,761,762,763,764,1185,1277,1484,1713,705,707,706,88,1936,811,812,813) "
	 * + " UNION ALL " +
	 * " SELECT digits(A.BRN_CD)||''||digits(A.AC_TYPE)||''||digits(A.CUST_NO)||''||digits(A.RUN_NO)||''||A.CHK_DIGT AS ACCOUNTS, A.AC_NAME AS TITLE, A.ACCR_AMT AS ACCRUAL,  "
	 * +
	 * " 'DEPOSIT ACCOUNTS' AS TYPE, '' AS DEAL_INFO FROM TERM_DEPO_AC_TL A, C2I_BRANCH_MAP_CUST_TL B WHERE A.BRN_CD = B.CONV_BRN_CD AND A.AC_TYPE = B.CONV_AC_TYPE AND A.CUST_NO = B.CONV_CUST_NO AND  "
	 * +
	 * " A.RUN_NO = B.CONV_RUN_NO AND A.CHK_DIGT = B.CONV_CHK_DIGT AND A.BRN_CD = "
	 * + conv_brn +
	 * " AND A.ACCR_AMT <> 0 AND B.OPTION = 1  AND A.AC_TYPE NOT IN (721,729,760,761,762,763,764,1185,1277,1484,1713,705,707,706,88,1936,811,812,813) "
	 * + " UNION ALL " +
	 * " SELECT digits(A.BRN_CD)||''||digits(A.AC_TYPE)||''||digits(A.CUST_NO)||''||digits(A.RUN_NO)||''||A.CHK_DIGT AS ACCOUNTS, A.BENEF_NAME AS TITLE, A.ACCR_AMT AS ACCRUAL,  "
	 * +
	 * "'DEALS' AS TYPE, A.DEAL_NO||'/'||A.RECEIPT_NO AS DEAL_INFO FROM DEAL_TL A, C2I_BRANCH_MAP_CUST_TL B WHERE A.BRN_CD = B.CONV_BRN_CD AND A.AC_TYPE = B.CONV_AC_TYPE AND A.CUST_NO = B.CONV_CUST_NO AND  "
	 * +
	 * " A.RUN_NO = B.CONV_RUN_NO AND A.CHK_DIGT = B.CONV_CHK_DIGT AND A.BRN_CD = "
	 * + conv_brn +
	 * " AND A.DEAL_STS IN ('A','R','Z') AND A.ACCR_AMT <> 0 AND B.OPTION = 1  AND A.AC_TYPE NOT IN (721,729,760,761,762,763,764,1185,1277,1484,1713,705,707,706,88,1936,811,812,813) "
	 * + " UNION ALL " +
	 * " SELECT A.IDEN||'-'||digits(A.MAIN_HD)||'-'||digits(A.SUB_HD_1)||'-'||digits(A.SUB_HD_2)||'-'||digits(A.RUN_NO) AS ACCOUNTS, A.AC_NAME AS TITLE, A.ACCR_IN AS ACCRUAL, "
	 * +
	 * " 'GL ACCOUNTS' AS TYPE, '' AS DEAL_INFO FROM GLSUB_TL A, GL_ACCR_TL B WHERE A.BRN_CD = "
	 * + conv_brn +
	 * " AND A.IDEN = 'L' AND A.MAIN_HD = 220 AND A.SUB_HD_1 = 31 AND A.SUB_HD_2 = 1 "
	 * +
	 * " AND A.RUN_NO = 1000 AND A.IDEN = B.IDEN AND A.MAIN_HD = B.MAIN_HD AND A.SUB_HD_1 = B.SUB_HD_2 AND "
	 * + " A.SUB_HD_2 = B.SUB_HD_2 AND A.RUN_NO = B.RUN_NO AND A.ACCR_IN <> 0 ";
	 * 
	 * System.out.println("(getBranchData) --> dealQry --> " + dealQry);
	 * 
	 * writeToFile(srcFile, cls_conn, dealQry, conv_brn);
	 * 
	 * if (this.Success) { this.ivjdlmMsg.addElement("Branch-" + conv_brn +
	 * ": No Accruals Found Against the Branch");
	 * this.ivjdlmMsg.addElement("Patch Executed Successfully."); } else {
	 * this.ivjdlmMsg.
	 * addElement("Accrual Validation Report Generated. You can see the report in "
	 * + srcFile); }
	 * 
	 * } catch (Exception e) { e.printStackTrace();
	 * this.ivjdlmMsg.addElement("Error in getBranchData(): " + e.getMessage());
	 * throw new Exception(); } }
	 */

	private utility.txtOnlyNumbers getConv_Branch() {
		if (conv_Brn == null) {
			try {
				com.ibm.ivj.et400.util.AS400FieldModel ivjLocalFieldModel;
				ivjLocalFieldModel = new com.ibm.ivj.et400.util.AS400FieldModel();
				ivjLocalFieldModel.setValidator(new com.ibm.ivj.et400.util.ComparisonRangeValidator());
				ivjLocalFieldModel.setDataAttributes(getLocalFieldModelDataAttributes());
				ivjLocalFieldModel.setFormatter(getLocalFieldModelEditcodeEditwordFormatter());
				conv_Brn = new utility.txtOnlyNumbers();
				conv_Brn.setName("conv_brn");
				conv_Brn.setFieldModel(ivjLocalFieldModel);
				conv_Brn.setToolTipText("Conventional Branch");
				conv_Brn.setText("");
				conv_Brn.setDisabledTextColor(java.awt.Color.black);
				conv_Brn.setFont(new java.awt.Font("sansserif", 0, 12));
				conv_Brn.setBounds(250, 25, 50, 19);

				conv_Brn.addFocusListener(new FocusAdapter() {

					@Override
					public void focusLost(FocusEvent arg0) {
						try {
							String branch_Code = conv_Brn.getText().toString();

							if (branch_Code.toString().equals("")) {
								return;
							} else {
								getMapBranches(branch_Code, cls_conn);
							}
						} catch (Exception e) {
							new MsgBox(e.getMessage());
							e.printStackTrace();
						}
					}

				});
				// user code begin {1}
				// user code end
			} catch (java.lang.Throwable ivjExc) {
				// user code begin {2}
				// user code end
				handleException(ivjExc);
			}
		}
		return conv_Brn;
	}

	private com.ibm.ivj.et400.util.DataAttributes getLocalFieldModelDataAttributes() {
		com.ibm.ivj.et400.util.DataAttributes ivjLocalFieldModelDataAttributes = null;
		try {
			/* Create part */
			ivjLocalFieldModelDataAttributes = new com.ibm.ivj.et400.util.DataAttributes();
			ivjLocalFieldModelDataAttributes.setAutoAdvance(false);
			ivjLocalFieldModelDataAttributes.setReverseImageColor(new java.awt.Color(255, 0, 0));
			ivjLocalFieldModelDataAttributes.setDecimalSymbol('.');
			ivjLocalFieldModelDataAttributes.setDataLength(4);
			ivjLocalFieldModelDataAttributes.setErrorBeep(true);
			ivjLocalFieldModelDataAttributes.setDataType(1);
			ivjLocalFieldModelDataAttributes.setDecimalPlaces(0);
		} catch (java.lang.Throwable ivjExc) {
			handleException(ivjExc);
		}
		;
		return ivjLocalFieldModelDataAttributes;
	}

	private com.ibm.ivj.et400.util.EditcodeEditwordFormatter getLocalFieldModelEditcodeEditwordFormatter() {
		com.ibm.ivj.et400.util.EditcodeEditwordFormatter ivjLocalFieldModelEditcodeEditwordFormatter = null;
		try {
			/* Create part */
			ivjLocalFieldModelEditcodeEditwordFormatter = new com.ibm.ivj.et400.util.EditcodeEditwordFormatter();
			ivjLocalFieldModelEditcodeEditwordFormatter.setEditCode('X');
		} catch (java.lang.Throwable ivjExc) {
			handleException(ivjExc);
		}
		;
		return ivjLocalFieldModelEditcodeEditwordFormatter;
	}

	private void getMapBranches(String branch_Code, Connection connection) {
		boolean isBrnValid = false;
		try {
			isBrnValid = setupClass.validateMapBranch(branch_Code, connection);
			if (isBrnValid) {
				this.ivjbtnStart.setEnabled(true);
			} else {
				new MsgBox("Branch Mapping not Found");
				this.ivjbtnStart.setEnabled(false);
			}

		} catch (Exception e) {
			this.ivjdlmMsg.addElement("Error in getMapBranches(): " + e.getMessage());
			e.printStackTrace();

		}
	}

}
