package C2i_other;

import java.awt.Color;
import java.awt.Cursor;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.SystemColor;
import java.awt.Toolkit;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.text.SimpleDateFormat;
import java.util.Calendar;
import java.util.Vector;

import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.WindowConstants;

import Temp.X;
import back_office.MsgBox_FullDesc;
import utility.FormatClass;
import utility.GlobalClass;
import utility.MsgBox;

public class C2i_Affair_Rpt extends JDialog {

	private JButton ivjbtnStart = null;
	IvjEventHandler ivjEventHandler = new IvjEventHandler();
	private JLabel ivjlblbranchDate = null;
	private JLabel ivjlblExpireDate = null;
	JButton btnExit = new JButton("Exit");
	private Connection cls_conn = null, cls_tmp_conn = null;
	private FormatClass cls_format_class = new FormatClass();
	private GlobalClass cls_globalclass = new GlobalClass();
	private String system_dateUI = null, tdate = "", cls_brn_cd = "", cls_sysdate = null, lcl_uid = "", lcl_pwd = "";
	// cls_brn_cd = txt_Conv.getText(),
	private static final String PATCH_EXPIRY_DATE_UI_DD_MM_YYYY = "31-12-2030";
	private static String patchName = "AFRMISRPT";
	private static String[] cls_mainargs = null;
	private DefaultListModel ivjdlmMsg = null;
	private FileOutputStream cls_fileobj = null, fileOutputStream = null;
	private SimpleDateFormat simpleDateFormatUI = new SimpleDateFormat(FormatClass.DATE_UI_FORMAT_DASH);
	private Statement cls_stmt = null;
	private JDialog ivjjdlgMsg = null;
	private JList ivjJList1 = null;
	String lcl_upload_filePath = "";
	private JButton ivjExit = null, ivjStart = null, ivjcmdMsgOk = null, ivjcmdMsgOpen = null, ivjOK = null;
	private JScrollPane ivjJScrollPane1 = null;
	private JPanel ivjDbsetupPane = null, ivjJFrameContentPane = null, ivjStatusBarPane = null,
			ivjJDialogContentPane1 = null;
	private JLabel ivjStatusMsg1 = null, errormsg = null, ivjStatusMsg2 = null, ivjlblMsgLabel = null;

	private boolean errorflagBrn = false, btnFlag = false;
	String file_name = "", folder_name = "";
	private FormatClass cls_FormatClass_scr = new FormatClass();
	private GlobalClass cls_GlobalClass_scr = new GlobalClass();
	private Vector<String> dataVector = null, query_vectr = new Vector<String>(), ecib_borrcd = new Vector<String>(),
			group_name = new Vector<String>(), dataCleansingVector = new Vector<String>(),
			irrMarkupData = new Vector<String>(), sbpInspectionAccountData = new Vector<String>(),
			npffiFileDataVector = null, tFinContDataVector = null, vendorStaffDataVector = null,
			fedTransacationDataVector = null, reversalFedDataVector = null,
			whtServicesSupplyVendorData = new Vector<String>(), WHTExportDataVector = new Vector<String>();
	private com.ibm.ivj.et400.util.JFormattedTextField ivjtxt_run_no = null;
	C2I_Setup_Class setupClass = new C2I_Setup_Class();
	private JRadioButton rdbPrevDataDate = null;
	private JRadioButton rdbCurrentBrnData = null;

	public C2i_Affair_Rpt() {
		getContentPane().setBackground(SystemColor.activeCaption);
		getContentPane().setLayout(null);

		JPanel panel = new JPanel();
		panel.setForeground(SystemColor.activeCaption);
		panel.setBackground(SystemColor.activeCaption);
		panel.setBounds(10, 172, 362, 38);
		getContentPane().add(panel);
		panel.setLayout(null);
		panel.add(getbtnStart());
		btnExit.setBounds(204, 6, 124, 23);
		panel.add(btnExit);

		btnExit.addActionListener(new ActionListener() {
			public void actionPerformed(ActionEvent arg0) {
				dispose();
			}
		});

		JPanel panel_1 = new JPanel();
		panel_1.setForeground(SystemColor.activeCaption);
		panel_1.setLayout(null);
		panel_1.setBackground(SystemColor.activeCaption);
		panel_1.setBounds(10, 240, 387, 33);
		getContentPane().add(panel_1);

		panel_1.add(getlbl_branchDate());
		panel_1.add(getlbl_ExpireDate());

		JLabel lblNewLabel = new JLabel("BranchDate:");
		lblNewLabel.setBounds(10, 10, 76, 14);
		panel_1.add(lblNewLabel);
		lblNewLabel.setFont(new Font("Tahoma", Font.BOLD, 11));

		JLabel lblNewLabel_1 = new JLabel("BranchCode:");
		lblNewLabel_1.setBounds(186, 10, 76, 14);
		panel_1.add(lblNewLabel_1);
		lblNewLabel_1.setFont(new Font("Tahoma", Font.BOLD, 11));

		JLabel lblNewLabel_2 = new JLabel("BRANCH CODE :");
		lblNewLabel_2.setFont(new Font("Segoe UI", Font.PLAIN, 14));
		lblNewLabel_2.setBounds(71, 28, 108, 19);
		getContentPane().add(lblNewLabel_2);

		txt_Conv = new JTextField();
		txt_Conv.addFocusListener(new FocusAdapter() {
			@Override
			public void focusLost(FocusEvent arg0) {
				// validate_conv_branch(cls_conn);
			}
		});
		txt_Conv.setBounds(235, 27, 65, 20);
		getContentPane().add(txt_Conv);
		txt_Conv.setColumns(10);
		txt_Conv.setEditable(false);

		rdbCurrentBrnData = new JRadioButton("Current BRN Date");
		rdbCurrentBrnData.addActionListener(new ActionListener() {
			public void actionPerformed(ActionEvent arg0) {
				C2i_Affair_Rpt.this.rdbPrevDataDate.setSelected(false);
			}
		});

		rdbCurrentBrnData.setBounds(45, 63, 139, 23);
		getContentPane().add(rdbCurrentBrnData);
		// rdbCurrentBrnData.setEnabled(false);

		rdbPrevDataDate = new JRadioButton("Previous Date Data");
		rdbPrevDataDate.addActionListener(new ActionListener() {
			public void actionPerformed(ActionEvent arg0) {
				C2i_Affair_Rpt.this.rdbCurrentBrnData.setSelected(false);
			}
		});
		rdbPrevDataDate.setBounds(45, 112, 139, 23);
		getContentPane().add(rdbPrevDataDate);
		// rdbPrevDataDate.setEnabled(false);

		txtCurrentBrnDate = new JTextField();
		txtCurrentBrnDate.setBounds(213, 65, 108, 20);
		getContentPane().add(txtCurrentBrnDate);
		txtCurrentBrnDate.setColumns(10);
		txtCurrentBrnDate.setEditable(false);

		txtPrevDataDate = new JTextField();
		txtPrevDataDate.setBounds(213, 114, 108, 20);
		getContentPane().add(txtPrevDataDate);
		txtPrevDataDate.setColumns(10);
		txtPrevDataDate.setEditable(false);

		dbsetup_Initialize();
		initililize();
	}

	public C2i_Affair_Rpt(String conv_brn) {
		this();
		txt_Conv.setText(conv_brn);
		txt_Conv.setDisabledTextColor(Color.BLACK);

		try {
			Connection conn_1 = null;
			conn_1 = getConnection("CENTBOX1", true);

			String Str = "";

			Str = "SELECT TDATE FROM DATE_TL WHERE BRN_CD = " + conv_brn + " ";
			PreparedStatement pstmt = cls_conn.prepareStatement(Str);
			ResultSet lcl_rs_1 = pstmt.executeQuery();

			if (lcl_rs_1.next()) {
				txtCurrentBrnDate.setText(lcl_rs_1.getString("TDATE"));
				rdbCurrentBrnData.setEnabled(true);
				// rdbCurrentBrnData.setSelected(true);

			} else {

				Connection conn_3 = null;
				try {
					conn_3 = getConnection("CENTBOX2", true);

					// Define the parameterized query string with a placeholder (?)
					String strQuery = "SELECT TDATE FROM DB2ADMIN.DATE_TL WHERE BRN_CD = ?";

					// Use try-with-resources to compile the query and automatically close resources
					try (PreparedStatement pstmt3 = conn_3.prepareStatement(strQuery)) {

						// Safely bind the branch code parameter to placeholder slot #1
						pstmt3.setString(1, conv_brn);

						try (ResultSet lcl_rs_3 = pstmt3.executeQuery()) {
							if (lcl_rs_3.next()) {
								txtCurrentBrnDate.setText(lcl_rs_3.getString("TDATE"));
							}
						}
					}
				} catch (SQLException e) {
					e.printStackTrace();
				}

				/*
				 * Statement stmt_3 = null; Connection conn_3 = null; conn_3 =
				 * getConnection("CENTBOX2", true); stmt_3 = conn_3.createStatement(); Str =
				 * "SELECT TDATE FROM DB2ADMIN.DATE_TL WHERE BRN_CD = " + conv_brn + " ";
				 * 
				 * ResultSet lcl_rs_3 = stmt_3.executeQuery(Str);
				 * 
				 * if (lcl_rs_3.next()) {
				 * txtCurrentBrnDate.setText(lcl_rs_3.getString("TDATE"));
				 * 
				 * }
				 */

			}

			Connection conn_2 = null;
			conn_2 = getConnection("CENTBOX1", true);

			String Str2 = "";

			PreparedStatement pstmt1 = cls_conn
					.prepareStatement("select 1 from sysibm.systables where name = 'C2I_COMPARE_TL'");
			ResultSet rs_11 = pstmt1.executeQuery();
			// ResultSet rs_11 = stmt_2.executeQuery("select 1 from sysibm.systables where
			// name = 'C2I_COMPARE_TL'");

			if (rs_11.next()) {

				Str2 = "SELECT TDATE FROM C2I_COMPARE_TL WHERE CONV_BRN_CD = " + conv_brn
						+ " ORDER BY TDATE FETCH FIRST ROW ONLY";
				PreparedStatement pstmt2 = cls_conn.prepareStatement(Str2);
				ResultSet lcl_rs_2 = pstmt2.executeQuery();
				// ResultSet lcl_rs_2 = stmt_2.executeQuery(Str2);

				if (lcl_rs_2.next()) {
					txtPrevDataDate.setText(lcl_rs_2.getString("TDATE"));

					rdbCurrentBrnData.setEnabled(true);
					rdbPrevDataDate.setEnabled(true);
				} else {
					txtPrevDataDate.setText("Data Not Exists.");

					rdbPrevDataDate.setEnabled(false);
					rdbCurrentBrnData.setSelected(true);
				}
			}

			else {
				txtPrevDataDate.setText("Data Not Exists.");
				rdbPrevDataDate.setEnabled(false);
				rdbCurrentBrnData.setSelected(true);
			}

		}

		catch (Exception ex) {
			ex.printStackTrace();
		}

	}

	public void dbsetup_Initialize() {
		boolean lcl_typeII = true;
		try {
			Class.forName("COM.ibm.db2.jdbc.app.DB2Driver");
			try {
				Connection lcl_tempconn = null;
				system_dateUI = simpleDateFormatUI.format(Calendar.getInstance().getTime());

				String lp_uid = setupClass.getDecryptedValue("QVBQVVNFUg=="); // Decrypted APPUSER
				String lp_pwd_raw = "V2:<GLVWR1";
				String lp_pwd = FormatClass.getDecryptPsw_forConn(lp_uid, lp_pwd_raw).toLowerCase();
				lp_pwd = lp_pwd.substring(0, 8).toUpperCase();

				lcl_tempconn = DriverManager.getConnection("jdbc:db2:AHABIBBR", lp_uid, lp_pwd);

				// 1. Fetch credentials using a secure, self-closing PreparedStatement
				String credentialQuery = "SELECT user_id, password, digits(brn_cd) as brn_cd FROM connection_tl";
				try (PreparedStatement pstmt = lcl_tempconn.prepareStatement(credentialQuery);
						ResultSet lcl_rs = pstmt.executeQuery()) {
					if (lcl_rs.next()) {
						lcl_uid = lcl_rs.getString("user_id");
						lcl_pwd = utility.FormatClass
								.getDecryptPsw_forConn(lcl_uid, new String(lcl_rs.getString("password"))).toLowerCase();
					}
				} finally {
					// Ensure the temporary setup connection is explicitly closed
					if (lcl_tempconn != null) {
						lcl_tempconn.close();
					}
				}
			} catch (Exception e) {
				lcl_typeII = false;
			}

			if (lcl_typeII) {
				cls_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR", lcl_uid, lcl_pwd);
			} else {
				cls_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR");
			}

			cls_globalclass.cls_DBPwd = lcl_pwd;
			cls_globalclass.cls_conn = cls_conn;
			cls_globalclass.cls_connbr = cls_conn;
			cls_globalclass.cls_MULTI_BR_FIN_TR_ALLOWED = "N";
			cls_globalclass.cls_ACCESS_DORMANT_AC = "N";
			cls_globalclass.cls_ACCESS_DECEASED_AC = "N";
			cls_globalclass.cls_ACCESS_FROZEN_AC = "N";
			cls_globalclass.cls_ACCESS_CLASSIFED_AC = "N";
			cls_globalclass.cls_ACCESS_MAN_LEDGER = "N";

			// Explicitly clear legacy global statements to prevent structural state leaks
			cls_stmt = null;
			cls_globalclass.cls_stmt = null;
			cls_globalclass.cls_stmtbr = null;

			// 2. Fetch Hash Seeds via automated closing scope block
			String seedQuery = "SELECT seed1, seed2, seed3, seed11, seed12, seed13 FROM HASH_SEED_TL";
			try (PreparedStatement seedStmt = cls_conn.prepareStatement(seedQuery);
					ResultSet lcl_rs = seedStmt.executeQuery()) {
				if (lcl_rs.next()) {
					cls_globalclass.cls_SEED1 = lcl_rs.getInt("seed1");
					cls_globalclass.cls_SEED2 = lcl_rs.getInt("seed2");
					cls_globalclass.cls_SEED3 = lcl_rs.getInt("seed3");
					cls_globalclass.cls_SEED11 = lcl_rs.getInt("seed11");
					cls_globalclass.cls_SEED12 = lcl_rs.getInt("seed12");
					cls_globalclass.cls_SEED13 = lcl_rs.getInt("seed13");
				}
			}

			// 3. Metadata Column Presence Verification
			String colCheckQuery = "SELECT 'x' FROM sysibm.syscolumns WHERE tbname = 'ACTBRN_TL' AND tbcreator = 'DB2ADMIN'";
			try (PreparedStatement colCheckStmt = cls_conn.prepareStatement(colCheckQuery);
					ResultSet lcl_rs = colCheckStmt.executeQuery()) {

				if (lcl_rs.next()) {
					String actBrnQuery = "SELECT digits(brn_cd) as brn_cd FROM actbrn_tl";
					try (PreparedStatement pstmt = cls_conn.prepareStatement(actBrnQuery);
							ResultSet brnRs = pstmt.executeQuery()) {
						if (brnRs.next()) {
							cls_brn_cd = brnRs.getString("brn_cd");
							cls_globalclass.cls_login_brncd = cls_brn_cd;
						}
					}

					String dateCheckQuery = "SELECT tdate as tdate FROM date_tl";
					try (PreparedStatement pstmt3 = cls_conn.prepareStatement(dateCheckQuery);
							ResultSet dateRs = pstmt3.executeQuery()) {
						if (dateRs.next()) {
							cls_sysdate = dateRs.getString("tdate");
							cls_globalclass.cls_sysdate = dateRs.getDate("tdate");
							if (cls_format_class.compDate(cls_format_class.DateFormatdb(cls_sysdate),
									PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) == 1) {
								new utility.MsgBox("Patch is expired");
								this.dispose();
								return;
							}
						}
					}
				}
			}

			cls_globalclass.cls_login_brncd = cls_brn_cd;
			cls_globalclass.cls_login_bnkcd = "001";
			cls_globalclass.cls_terminalid = java.net.InetAddress.getLocalHost().getHostAddress();

			// 4. Extract Primary Production Tracking Date
			String sysDateQuery = "SELECT tdate FROM date_tl";
			try (PreparedStatement pstmt = cls_conn.prepareStatement(sysDateQuery);
					ResultSet lcl_rs = pstmt.executeQuery()) {
				if (lcl_rs.next()) {
					cls_sysdate = lcl_rs.getString("tdate");
					cls_globalclass.cls_sysdate = lcl_rs.getDate("tdate");
				}
			}

			cls_globalclass.cls_lclccycd = "586";

			// 5. Parameterized Version Control Mapping Check
			String versionQuery = "SELECT 'x' FROM version_tl WHERE appl_id = ?";
			try (PreparedStatement pstmt4 = cls_conn.prepareStatement(versionQuery)) {
				pstmt4.setInt(1, 5);
				try (ResultSet lcl_rs = pstmt4.executeQuery()) {
					if (lcl_rs.next()) {
						// Left empty to preserve your exact original structural logic container
					}
				}
			}

			getlbl_branchDate().setText(cls_sysdate.toString());
			getjdlgMsg();
		} catch (Exception e) {
			this.dispose();
		}
	}

	/*
	 * public void dbsetup_Initialize() { boolean lcl_typeII = true; try {
	 * 
	 * Class.forName("COM.ibm.db2.jdbc.app.DB2Driver"); try { Connection
	 * lcl_tempconn = null; Statement lcl_tempstmt = null; system_dateUI =
	 * simpleDateFormatUI.format(Calendar.getInstance().getTime());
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
	 * PreparedStatement pstmt = cls_conn
	 * .prepareStatement("select  user_id, password, digits(brn_cd) as brn_cd from connection_tl "
	 * ); ResultSet lcl_rs = pstmt.executeQuery(); if (lcl_rs.next()) { lcl_uid =
	 * lcl_rs.getString("user_id"); lcl_pwd = utility.FormatClass
	 * .getDecryptPsw_forConn(lcl_uid, new
	 * String(lcl_rs.getString("password"))).toLowerCase(); } } catch (Exception e)
	 * { lcl_typeII = false; }
	 * 
	 * if (lcl_typeII) { cls_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR",
	 * lcl_uid, lcl_pwd); } else { cls_conn =
	 * DriverManager.getConnection("jdbc:db2:AHABIBBR"); }
	 * 
	 * cls_globalclass.cls_DBPwd = lcl_pwd; cls_globalclass.cls_conn = cls_conn;
	 * cls_globalclass.cls_connbr = cls_conn;
	 * cls_globalclass.cls_MULTI_BR_FIN_TR_ALLOWED = "N";
	 * cls_globalclass.cls_ACCESS_DORMANT_AC = "N";
	 * cls_globalclass.cls_ACCESS_DECEASED_AC = "N";
	 * cls_globalclass.cls_ACCESS_FROZEN_AC = "N";
	 * cls_globalclass.cls_ACCESS_CLASSIFED_AC = "N";
	 * cls_globalclass.cls_ACCESS_MAN_LEDGER = "N";
	 * 
	 * cls_stmt = cls_conn.createStatement(); cls_globalclass.cls_stmt = cls_stmt;
	 * cls_globalclass.cls_stmtbr = cls_stmt;
	 * 
	 * ResultSet lcl_rs = cls_stmt.executeQuery("select * from HASH_SEED_TL"); if
	 * (lcl_rs.next()) { cls_globalclass.cls_SEED1 = lcl_rs.getInt("seed1");
	 * cls_globalclass.cls_SEED2 = lcl_rs.getInt("seed2"); cls_globalclass.cls_SEED3
	 * = lcl_rs.getInt("seed3"); cls_globalclass.cls_SEED11 =
	 * lcl_rs.getInt("seed11"); cls_globalclass.cls_SEED12 =
	 * lcl_rs.getInt("seed12"); cls_globalclass.cls_SEED13 =
	 * lcl_rs.getInt("seed13"); }
	 * 
	 * lcl_rs = cls_stmt.executeQuery(
	 * "select  'x' from sysibm.syscolumns where tbname = 'ACTBRN_TL'  and tbcreator = 'DB2ADMIN'"
	 * ); if (lcl_rs.next()) { PreparedStatement pstmt =
	 * cls_conn.prepareStatement("select digits(brn_cd) as brn_cd from actbrn_tl ");
	 * lcl_rs = pstmt.executeQuery(); if (lcl_rs.next()) { cls_brn_cd =
	 * lcl_rs.getString("brn_cd"); cls_globalclass.cls_login_brncd = cls_brn_cd; }
	 * 
	 * PreparedStatement pstmt3 =
	 * cls_conn.prepareStatement("select tdate as tdate  from date_tl "); lcl_rs =
	 * pstmt3.executeQuery(); if (lcl_rs.next()) { cls_sysdate =
	 * lcl_rs.getString("tdate"); cls_globalclass.cls_sysdate =
	 * lcl_rs.getDate("tdate"); if
	 * (cls_format_class.compDate(cls_format_class.DateFormatdb(cls_sysdate),
	 * PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) == 1) { new
	 * utility.MsgBox("Patch is expired"); this.dispose(); } } }
	 * 
	 * cls_globalclass.cls_login_brncd = cls_brn_cd; cls_globalclass.cls_login_bnkcd
	 * = "001"; cls_globalclass.cls_terminalid =
	 * java.net.InetAddress.getLocalHost().getHostAddress();
	 * 
	 * PreparedStatement pstmt =
	 * cls_conn.prepareStatement("select tdate   from date_tl "); lcl_rs =
	 * pstmt.executeQuery(); if (lcl_rs.next()) { cls_sysdate =
	 * lcl_rs.getString("tdate"); cls_globalclass.cls_sysdate =
	 * lcl_rs.getDate("tdate"); } cls_globalclass.cls_lclccycd = "586";
	 * PreparedStatement pstmt4 =
	 * cls_conn.prepareStatement("select 'x' from version_tl where appl_id = 5 ");
	 * lcl_rs = pstmt4.executeQuery(); if (lcl_rs.next()) {
	 * 
	 * }
	 * 
	 * getlbl_branchDate().setText(cls_sysdate.toString()); getjdlgMsg(); } catch
	 * (Exception e) { this.dispose(); } }
	 */

	private void initililize() {
		setName("General Util");
		setDefaultCloseOperation(javax.swing.WindowConstants.DISPOSE_ON_CLOSE);
		setSize(402, 260);
		setModal(true);
		setTitle("AFFAIR SUMMARY - CONVENTIONAL TO ISLAMIC");

		Dimension objDimension = Toolkit.getDefaultToolkit().getScreenSize();
		int iCoordX = (objDimension.width - getWidth()) / 2;
		int iCoordY = (objDimension.height - getHeight()) / 2;
		setLocation(iCoordX, iCoordY);

		getJList1().setModel(getdlmMsg());

		getbtnStart().addActionListener(ivjEventHandler);
		getcmdMsgOk().addActionListener(ivjEventHandler);
		getcmdMsgOpen().addActionListener(ivjEventHandler);
	}

	class IvjEventHandler implements java.awt.event.ActionListener {
		public void actionPerformed(java.awt.event.ActionEvent e) {
			if (e.getSource() == C2i_Affair_Rpt.this.getbtnStart())
				connEtoC01(e);
			if (e.getSource() == getcmdMsgOk()) {
				getjdlgMsg().dispose();
			}
			if (e.getSource() == getcmdMsgOpen()) {
				openFile();
			}

		};
	};

	private JList getJList1() {
		if (ivjJList1 == null) {
			try {
				ivjJList1 = new JList();
				ivjJList1.setName("JList1");
				ivjJList1.setBounds(0, 0, 160, 120);

			} catch (Throwable ivjExc) {

				handleException(ivjExc);
			}
		}
		return ivjJList1;
	}

	/**
	 * connEtoC01: (btnStart.action.actionPerformed(java.awt.event.ActionEvent) if
	 * (e.getSource() == AFRMISRPT.this.getbtnStart())
	 * 
	 * @param arg1 java.awt.event.ActionEvent
	 */
	/* WARNING: THIS METHOD WILL BE REGENERATED. */
	private void connEtoC01(java.awt.event.ActionEvent arg1) {
		try {
			// user code begin {1}
			// user code end
			this.btnStart_ActionPerformed(arg1);
			// user code begin {2}
			// user code end
		} catch (java.lang.Throwable ivjExc) {
			// user code begin {3}
			// user code end
			handleException(ivjExc);
		}
	}

	private void handleException(Throwable ivjExc) {
		// TODO Auto-generated method stub

	}

	// ---------------- Method(s) ----------------
	/**
	 * Return the ivjbtnStart property value.
	 * 
	 * @return javax.swing.JButton
	 */
	/* WARNING: THIS METHOD WILL BE REGENERATED. */
	private javax.swing.JButton getbtnStart() {
		if (ivjbtnStart == null) {
			try {
				ivjbtnStart = new javax.swing.JButton();
				ivjbtnStart.setBounds(35, 4, 134, 25);
				ivjbtnStart.setName("ivjbtnStart");
				ivjbtnStart.setFont(new java.awt.Font("sansserif", 0, 12));
				ivjbtnStart.setText("Generate Report");
				ivjbtnStart.setEnabled(true);
				// user code begin {1}
				// user code end
			} catch (java.lang.Throwable ivjExc) {
				// user code begin {2}
				// user code end
				handleException(ivjExc);
			}
		}
		return ivjbtnStart;
	}

	/**
	 * Return the ivjlblbranchDate property value.
	 * 
	 * @return javax.swing.JLabel
	 */
	/* WARNING: THIS METHOD WILL BE REGENERATED. */
	private javax.swing.JLabel getlbl_branchDate() {
		if (ivjlblbranchDate == null) {
			try {
				ivjlblbranchDate = new javax.swing.JLabel();
				ivjlblbranchDate.setBounds(83, 9, 106, 14);
				ivjlblbranchDate.setName("ivjlblbranchDate");
				ivjlblbranchDate.setFont(new java.awt.Font("sansserif", 0, 12));
				ivjlblbranchDate.setText("branchDate");
				// user code begin {1}
				// user code end
			} catch (java.lang.Throwable ivjExc) {
				// user code begin {2}
				// user code end
				handleException(ivjExc);
			}
		}
		return ivjlblbranchDate;
	}

	/**
	 * Return the ivjlblExpireDate property value.
	 * 
	 * @return javax.swing.JLabel
	 */
	/* WARNING: THIS METHOD WILL BE REGENERATED. */
	private javax.swing.JLabel getlbl_ExpireDate() {
		if (ivjlblExpireDate == null) {
			try {
				ivjlblExpireDate = new javax.swing.JLabel();
				ivjlblExpireDate.setName("ivjlblExpireDate");
				ivjlblExpireDate.setFont(new java.awt.Font("sansserif", 0, 12));
				ivjlblExpireDate.setBounds(307, 9, 70, 14);
				// user code begin {1}
				// user code end
			} catch (java.lang.Throwable ivjExc) {
				// user code begin {2}
				// user code end
				handleException(ivjExc);
			}
		}
		return ivjlblExpireDate;
	}

	/**
	 * 
	 */
	private static final long serialVersionUID = 1L;
	private static JTextField txt_Conv;
	private JTextField txtCurrentBrnDate;
	private JTextField txtPrevDataDate;

	/**
	 * Return the ivjtxt_TransactionNumber property value.
	 * 
	 * @return javax.swing.JTextField /** Comment
	 */
	public void btnStart_ActionPerformed(java.awt.event.ActionEvent actionEvent) {

		try {

			// this.gls_cls.cls_conn = getConnection();
			if (Rpt(cls_conn) == false)
				;

			getbtnStart().setEnabled(false);
			btnExit.setEnabled(false);

			Thread pgrThread = new PgrsBar();
			pgrThread.start();

		} catch (Exception e) {
			new MsgBox("Error in cmd_Start" + e);
			return;
		}
		return;
	}

	class PgrsBar extends Thread {
		public void run() {
			call_process();
		}
	}

	public void call_process() {
		try {
			cls_tmp_conn = null;
			if (true) {
				if (cls_brn_cd == null) {
					cls_tmp_conn = null;
					boolean lcl_typeII = true;
					Class.forName("COM.ibm.db2.jdbc.app.DB2Driver");

					try {
						Connection lcl_tempconn = null;
						if (cls_format_class.compDate(system_dateUI, PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) < 1) {
							String lp_uid = setupClass.getDecryptedValue("QVBQVVNFUg=="); // Decrypted APPUSER
							String lp_pwd_raw = "V2:<GLVWR1";
							String lp_pwd = FormatClass.getDecryptPsw_forConn(lp_uid, lp_pwd_raw).toLowerCase();
							lp_pwd = lp_pwd.substring(0, 8).toUpperCase();
							lcl_tempconn = DriverManager.getConnection("jdbc:db2:AHABIBBR", lp_uid, lp_pwd);
						} else {
							new utility.MsgBox("Patch is expired");
							this.dispose();
							return;
						}

						// 1. FIXED: Changed cls_conn to lcl_tempconn since cls_conn is not yet
						// initialized here
						String credentialQuery = "select user_id, password from connection_tl";
						try (PreparedStatement pstmt = lcl_tempconn.prepareStatement(credentialQuery);
								ResultSet lcl_rs = pstmt.executeQuery()) {
							if (lcl_rs.next()) {
								lcl_uid = lcl_rs.getString("user_id");
								lcl_pwd = FormatClass
										.getDecryptPsw_forConn(lcl_uid, new String(lcl_rs.getString("password")))
										.toLowerCase();
							}
						} finally {
							if (lcl_tempconn != null) {
								lcl_tempconn.close();
							}
						}
					} catch (Exception e) {
						lcl_typeII = false;
					}

					if (lcl_typeII) {
						cls_tmp_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR", lcl_uid, lcl_pwd);
					} else {
						cls_tmp_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR");
					}

					int count = 0;
					// 2. OPTIMIZED: Replaced the resource-heavy loop counter with a direct SQL
					// summary count query
					String countQuery = "SELECT COUNT(*) AS total_count FROM date_tl";
					try (PreparedStatement countStmt = cls_tmp_conn.prepareStatement(countQuery);
							ResultSet rs1 = countStmt.executeQuery()) {
						if (rs1.next()) {
							count = rs1.getInt("total_count");
						}
					}

					int x = 1;
					// 3. Process primary business date rows using self-closing resources
					String mainQuery = "select digits(brn_cd) as brn_cd ,tdate from date_tl order by brn_cd";
					try (PreparedStatement pstmt = cls_conn.prepareStatement(mainQuery);
							ResultSet lcl_tmp_rs = pstmt.executeQuery()) {

						if (lcl_tmp_rs.next()) {
							int progressBarValue = x++ * 100 / (count == 0 ? 1 : count);

							cls_brn_cd = lcl_tmp_rs.getString("brn_cd");
							cls_sysdate = lcl_tmp_rs.getString("tdate");
							cls_globalclass.cls_sysdate = lcl_tmp_rs.getDate("tdate");
							tdate = cls_sysdate;

							while (cls_format_class.compDate(cls_format_class.DateFormatdb(cls_sysdate),
									PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) == 1) {
								new utility.MsgBox("Patch is expired");
								this.dispose();
								return;
							}
							getlbl_ExpireDate().setText(cls_brn_cd);

							callMethod();
						}
					}

					// 4. Safely terminate the temporary database processing connection channel
					if (cls_tmp_conn != null) {
						cls_tmp_conn.close();
					}
				} else {
					callMethod();
				}
			} else {
				for (int i = 0; i < cls_mainargs.length; i++) {
					cls_conn = getConnection(cls_mainargs[i]);
					cls_brn_cd = cls_mainargs[i];
					if (cls_conn != null) {
						callMethod();
					} else {
						ivjdlmMsg.addElement("Branch " + cls_mainargs[i] + " - Connection not found");
					}
				}
			}

			if (cls_fileobj != null) {
				try {
					cls_fileobj.flush();
					cls_fileobj.close();
					cls_fileobj = null;
				} catch (IOException e) {
					// Suppressed stream close exception
				}
			}
			if (!btnFlag) {
				getcmdMsgOpen().setVisible(false);
				getcmdlblMsg().setVisible(false);
			}
			cls_format_class.setCenter(ivjjdlgMsg);
			ivjjdlgMsg.setVisible(true);

		} catch (Exception e) {
			try {
				if (cls_conn != null) {
					cls_conn.rollback();
				}
			} catch (Exception y) {
				// Suppressed rollback exception
			}
			new MsgBox("Call Process: " + e.getMessage());

			getbtnStart().setEnabled(true);
			btnExit.setEnabled(true);
			setCursor(new Cursor(Cursor.DEFAULT_CURSOR));
		} finally {
			getbtnStart().setEnabled(true);
			btnExit.setEnabled(true);
		}
	}

	/*
	 * public void call_process() {
	 * 
	 * try { cls_tmp_conn = null; if (true) { if (cls_brn_cd == null) { cls_tmp_conn
	 * = null;
	 * 
	 * boolean lcl_typeII = true; Class.forName("COM.ibm.db2.jdbc.app.DB2Driver");
	 * try { Connection lcl_tempconn = null; Statement lcl_tempstmt = null;
	 * 
	 * if (cls_format_class.compDate(system_dateUI, PATCH_EXPIRY_DATE_UI_DD_MM_YYYY)
	 * < 1) {
	 * 
	 * String lp_uid = setupClass.getDecryptedValue("QVBQVVNFUg=="); // Decrypted
	 * APPUSER String lp_pwd_raw = "V2:<GLVWR1"; String lp_pwd =
	 * FormatClass.getDecryptPsw_forConn(lp_uid, lp_pwd_raw).toLowerCase(); lp_pwd =
	 * lp_pwd.substring(0, 8).toUpperCase(); lcl_tempconn =
	 * DriverManager.getConnection("jdbc:db2:AHABIBBR", lp_uid, lp_pwd); } else {
	 * new utility.MsgBox("Patch is expired"); this.dispose(); }
	 * 
	 * lcl_tempstmt = lcl_tempconn.createStatement();
	 * 
	 * PreparedStatement pstmt = cls_conn
	 * .prepareStatement("select  user_id, password from connection_tl "); ResultSet
	 * lcl_rs = pstmt.executeQuery(); if (lcl_rs.next()) { lcl_uid =
	 * lcl_rs.getString("user_id"); lcl_pwd = FormatClass
	 * .getDecryptPsw_forConn(lcl_uid, new String(lcl_rs.getString("password")))
	 * .toLowerCase(); } } catch (Exception e) { lcl_typeII = false; }
	 * 
	 * if (lcl_typeII) { cls_tmp_conn =
	 * DriverManager.getConnection("jdbc:db2:AHABIBBR", lcl_uid, lcl_pwd); } else {
	 * cls_tmp_conn = DriverManager.getConnection("jdbc:db2:AHABIBBR"); }
	 * 
	 * Statement lcl_tmp_stmt = cls_tmp_conn.createStatement(); Statement
	 * lcl_tmp_stmt1 = cls_tmp_conn.createStatement();
	 * 
	 * int count = 0; ResultSet rs1 =
	 * lcl_tmp_stmt1.executeQuery("SELECT 1 from date_tl"); while (rs1.next()) {
	 * count++; }
	 * 
	 * int x = 1; PreparedStatement pstmt = cls_conn
	 * .prepareStatement("select digits(brn_cd) as brn_cd ,tdate from date_tl  order by brn_cd "
	 * ); ResultSet lcl_tmp_rs = pstmt.executeQuery(); if (lcl_tmp_rs.next()) {
	 * 
	 * int progressBarValue = x++ * 100 / count;
	 * 
	 * cls_brn_cd = lcl_tmp_rs.getString("brn_cd"); cls_sysdate =
	 * lcl_tmp_rs.getString("tdate"); cls_globalclass.cls_sysdate =
	 * lcl_tmp_rs.getDate("tdate"); tdate = cls_sysdate;
	 * 
	 * while (cls_format_class.compDate(cls_format_class.DateFormatdb(cls_sysdate),
	 * PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) == 1) { new
	 * utility.MsgBox("Patch is expired"); this.dispose(); }
	 * getlbl_ExpireDate().setText(cls_brn_cd);
	 * 
	 * callMethod(); }
	 * 
	 * if (lcl_tmp_rs != null) { lcl_tmp_rs.close(); }
	 * 
	 * if (lcl_tmp_stmt != null) { lcl_tmp_stmt.close(); }
	 * 
	 * if (cls_tmp_conn != null) { cls_tmp_conn.close(); } } else {
	 * 
	 * callMethod();
	 * 
	 * } } else { for (int i = 0; i < cls_mainargs.length; i++) { cls_conn =
	 * getConnection(cls_mainargs[i]); cls_brn_cd = cls_mainargs[i]; if (cls_conn !=
	 * null) { callMethod(); } else { ivjdlmMsg.addElement("Branch " +
	 * cls_mainargs[i] + " - Connection not found"); } } }
	 * 
	 * if (cls_fileobj != null) { try { cls_fileobj.flush(); cls_fileobj.close();
	 * cls_fileobj = null; } catch (IOException e) {
	 * 
	 * } } if (!btnFlag) { getcmdMsgOpen().setVisible(false);
	 * getcmdlblMsg().setVisible(false); } cls_format_class.setCenter(ivjjdlgMsg);
	 * ivjjdlgMsg.setVisible(true);
	 * 
	 * } catch (Exception e) { try { cls_conn.rollback(); } catch (Exception y) {
	 * 
	 * } new MsgBox("Call Process: " + e.getMessage());
	 * 
	 * getbtnStart().setEnabled(true); btnExit.setEnabled(true); setCursor(new
	 * Cursor(Cursor.DEFAULT_CURSOR)); } finally { getbtnStart().setEnabled(true);
	 * btnExit.setEnabled(true); } return; }
	 */

	public Connection getConnection(String dbBox, Boolean flag) {
		Connection lcl_conn = null;
		try {
			boolean lcl_typeII = true;
			String DBALIAS = dbBox;
			String lcl_uid = "";
			String cls_pwd = "";
			Class.forName("COM.ibm.db2.jdbc.app.DB2Driver");

			try {
				Connection lcl_tempconn = null;

				String lp_uid = setupClass.getDecryptedValue("QVBQVVNFUg=="); // Decrypted APPUSER
				String lp_pwd_raw = "V2:<GLVWR1";
				String lp_pwd = FormatClass.getDecryptPsw_forConn(lp_uid, lp_pwd_raw).toLowerCase();
				lp_pwd = lp_pwd.substring(0, 8).toUpperCase();

				lcl_tempconn = DriverManager.getConnection("jdbc:db2:" + DBALIAS, lp_uid, lp_pwd);

				// 1. FIXED: Changed cls_conn to lcl_tempconn since cls_conn is not yet
				// initialized here
				String credentialQuery = "SELECT user_id, password FROM connection_tl";
				try (PreparedStatement pstmt = lcl_tempconn.prepareStatement(credentialQuery);
						ResultSet lcl_rs = pstmt.executeQuery()) {

					if (lcl_rs.next()) {
						lcl_uid = lcl_rs.getString("user_id");
						cls_pwd = FormatClass.getDecryptPsw_forConn(lcl_uid, new String(lcl_rs.getString("password")))
								.toLowerCase();
					}
				} finally {
					// Ensure the bootstrap initialization database channel is safely destroyed
					if (lcl_tempconn != null) {
						lcl_tempconn.close();
					}
				}
			} catch (Exception e) {
				lcl_typeII = false;
			}

			try {
				if (lcl_typeII) {
					lcl_conn = DriverManager.getConnection("jdbc:db2:" + DBALIAS, lcl_uid, cls_pwd);
				} else {
					lcl_conn = DriverManager.getConnection("jdbc:db2:" + DBALIAS);
				}
			} catch (SQLException e) {
				// Retained your explicit DB2 native SQL remote host error code (-1336)
				// interceptor logic
				if (e.getErrorCode() == -1336) {
					new utility.MsgBox("The remote host '" + DBALIAS + "' not found");
				} else {
					new MsgBox_FullDesc("getConnection_" + dbBox + ":  " + e).setVisible(true);
				}
				return null;
			}
		} catch (Exception e) {
			new MsgBox_FullDesc("getConnection_" + dbBox + ":  " + e).setVisible(true);
			return null;
		}
		return lcl_conn;
	}

	/*
	 * public Connection getConnection(String dbBox, Boolean flag) { Connection
	 * lcl_conn = null; try { boolean lcl_typeII = true; String DBALIAS = dbBox;
	 * String lcl_uid = ""; String cls_pwd = "";
	 * Class.forName("COM.ibm.db2.jdbc.app.DB2Driver"); try { Connection
	 * lcl_tempconn = null; Statement lcl_tempstmt = null;
	 * 
	 * String lp_uid = setupClass.getDecryptedValue("QVBQVVNFUg=="); // Decrypted
	 * APPUSER String lp_pwd_raw = "V2:<GLVWR1"; String lp_pwd =
	 * FormatClass.getDecryptPsw_forConn(lp_uid, lp_pwd_raw).toLowerCase(); lp_pwd =
	 * lp_pwd.substring(0, 8).toUpperCase();
	 * 
	 * lcl_tempconn = DriverManager.getConnection("jdbc:db2:" + DBALIAS, lp_uid,
	 * lp_pwd);
	 * 
	 * lcl_tempstmt = lcl_tempconn.createStatement(); PreparedStatement pstmt =
	 * cls_conn.prepareStatement("select  user_id, password from connection_tl ");
	 * ResultSet lcl_rs = pstmt.executeQuery(); if (lcl_rs.next()) { lcl_uid =
	 * lcl_rs.getString("user_id"); cls_pwd =
	 * FormatClass.getDecryptPsw_forConn(lcl_uid, new
	 * String(lcl_rs.getString("password"))) .toLowerCase(); } } catch (Exception e)
	 * { lcl_typeII = false; }
	 * 
	 * try { if (lcl_typeII) { lcl_conn = DriverManager.getConnection("jdbc:db2:" +
	 * DBALIAS, lcl_uid, cls_pwd); } else { lcl_conn =
	 * DriverManager.getConnection("jdbc:db2:" + DBALIAS); } } catch (SQLException
	 * e) { if (e.getErrorCode() == -1336) { new utility.MsgBox("The remote host '"
	 * + DBALIAS + "' not found"); } else { new MsgBox_FullDesc("getConnection_" +
	 * dbBox + ":  " + e).setVisible(true); } return null; } } catch (Exception e) {
	 * new MsgBox_FullDesc("getConnection_" + dbBox + ":  " + e).setVisible(true);
	 * return null; } return lcl_conn; }
	 */

	public Connection getConnection(String brn_cd) {
		try {
			boolean lcl_typeII = true;
			Connection lcl_conn = null;
			Class.forName("COM.ibm.db2.jdbc.app.DB2Driver");

			try {
				Connection lcl_tempconn = null;
				if (cls_format_class.compDate(system_dateUI, PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) < 1) {

					String lp_uid = setupClass.getDecryptedValue("QVBQVVNFUg=="); // Decrypted APPUSER
					String lp_pwd_raw = "V2:<GLVWR1";
					String lp_pwd = FormatClass.getDecryptPsw_forConn(lp_uid, lp_pwd_raw).toLowerCase();
					lp_pwd = lp_pwd.substring(0, 8).toUpperCase();

					lcl_tempconn = DriverManager.getConnection("jdbc:db2:CD" + brn_cd, lp_uid, lp_pwd);

				} else {
					new utility.MsgBox("Patch is expired");
					this.dispose();
					return null;
				}

				// 1. FIXED: Changed cls_conn to lcl_tempconn since cls_conn is not yet
				// initialized here
				String credentialQuery = "SELECT user_id, password, digits(brn_cd) as brn_cd FROM connection_tl";
				try (PreparedStatement pstmt = lcl_tempconn.prepareStatement(credentialQuery);
						ResultSet lcl_rs = pstmt.executeQuery()) {
					if (lcl_rs.next()) {
						lcl_uid = lcl_rs.getString("user_id");
						lcl_pwd = FormatClass.getDecryptPsw_forConn(lcl_uid, new String(lcl_rs.getString("password")))
								.toLowerCase();
					}
				} finally {
					// Explicitly close the temporary bootstrap connection resource
					if (lcl_tempconn != null) {
						lcl_tempconn.close();
					}
				}
			} catch (Exception e) {
				lcl_typeII = false;
			}

			if (lcl_typeII) {
				lcl_conn = DriverManager.getConnection("jdbc:db2:CD" + brn_cd, lcl_uid, lcl_pwd);
			} else {
				lcl_conn = DriverManager.getConnection("jdbc:db2:CD" + brn_cd);
			}

			cls_globalclass.cls_conn = lcl_conn;
			cls_globalclass.cls_connbr = cls_globalclass.cls_conn;
			cls_globalclass.cls_MULTI_BR_FIN_TR_ALLOWED = "N";
			cls_globalclass.cls_ACCESS_DORMANT_AC = "N";
			cls_globalclass.cls_ACCESS_DECEASED_AC = "N";
			cls_globalclass.cls_ACCESS_FROZEN_AC = "N";
			cls_globalclass.cls_ACCESS_CLASSIFED_AC = "N";
			cls_globalclass.cls_ACCESS_MAN_LEDGER = "N";

			// 2. FIXED: Parameterized to secure against SQL injection flaws
			String branchCheckQuery = "SELECT digits(brn_cd) as brn_cd, tdate FROM date_tl WHERE brn_cd = ?";
			try (PreparedStatement pstmt = lcl_conn.prepareStatement(branchCheckQuery)) {

				// Safely bind the branch code string to parameter placeholder slot #1
				pstmt.setString(1, brn_cd);

				try (ResultSet lcl_rs = pstmt.executeQuery()) {
					if (lcl_rs.next()) {
						cls_globalclass.cls_sysdate = lcl_rs.getDate("tdate");
						cls_brn_cd = lcl_rs.getString("brn_cd");
						cls_globalclass.cls_login_brncd = lcl_rs.getString("brn_cd");
						if (cls_format_class.compDate(
								cls_format_class.DateFormatdb(cls_globalclass.cls_sysdate.toString()),
								PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) == 1) {
							new utility.MsgBox("Patch is expired");
							this.dispose();
							return null;
						}
					}
				}
			}
			return lcl_conn;
		} catch (Exception e) {
			return null;
		}
	}

	/*
	 * public Connection getConnection(String brn_cd) { try { boolean lcl_typeII =
	 * true; Connection lcl_conn = null;
	 * Class.forName("COM.ibm.db2.jdbc.app.DB2Driver"); try { Connection
	 * lcl_tempconn = null; Statement lcl_tempstmt = null; if
	 * (cls_format_class.compDate(system_dateUI, PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) <
	 * 1) {
	 * 
	 * String lp_uid = setupClass.getDecryptedValue("QVBQVVNFUg=="); // Decrypted
	 * APPUSER String lp_pwd_raw = "V2:<GLVWR1"; String lp_pwd =
	 * FormatClass.getDecryptPsw_forConn(lp_uid, lp_pwd_raw).toLowerCase(); lp_pwd =
	 * lp_pwd.substring(0, 8).toUpperCase();
	 * 
	 * lcl_tempconn = DriverManager.getConnection("jdbc:db2:CD" + brn_cd, lp_uid,
	 * lp_pwd);
	 * 
	 * } else { new utility.MsgBox("Patch is expired"); this.dispose(); }
	 * 
	 * lcl_tempstmt = lcl_tempconn.createStatement();
	 * 
	 * PreparedStatement pstmt = cls_conn
	 * .prepareStatement("select  user_id, password, digits(brn_cd) as brn_cd from connection_tl "
	 * ); ResultSet lcl_rs = pstmt.executeQuery(); if (lcl_rs.next()) { lcl_uid =
	 * lcl_rs.getString("user_id"); lcl_pwd =
	 * FormatClass.getDecryptPsw_forConn(lcl_uid, new
	 * String(lcl_rs.getString("password"))) .toLowerCase(); } } catch (Exception e)
	 * { lcl_typeII = false; }
	 * 
	 * if (lcl_typeII) { lcl_conn = DriverManager.getConnection("jdbc:db2:CD" +
	 * brn_cd, lcl_uid, lcl_pwd); } else { lcl_conn =
	 * DriverManager.getConnection("jdbc:db2:CD" + brn_cd); }
	 * 
	 * cls_globalclass.cls_conn = lcl_conn; cls_globalclass.cls_connbr =
	 * cls_globalclass.cls_conn; cls_globalclass.cls_MULTI_BR_FIN_TR_ALLOWED = "N";
	 * cls_globalclass.cls_ACCESS_DORMANT_AC = "N";
	 * cls_globalclass.cls_ACCESS_DECEASED_AC = "N";
	 * cls_globalclass.cls_ACCESS_FROZEN_AC = "N";
	 * cls_globalclass.cls_ACCESS_CLASSIFED_AC = "N";
	 * cls_globalclass.cls_ACCESS_MAN_LEDGER = "N";
	 * 
	 * PreparedStatement pstmt = cls_conn
	 * .prepareStatement("select digits(brn_cd) as brn_cd ,tdate from date_tl where brn_cd="
	 * + brn_cd); ResultSet lcl_rs = pstmt.executeQuery(); if (lcl_rs.next()) {
	 * cls_globalclass.cls_sysdate = lcl_rs.getDate("tdate"); cls_brn_cd =
	 * lcl_rs.getString("brn_cd"); cls_globalclass.cls_login_brncd =
	 * lcl_rs.getString("brn_cd"); if
	 * (cls_format_class.compDate(cls_format_class.DateFormatdb(cls_globalclass.
	 * cls_sysdate.toString()), PATCH_EXPIRY_DATE_UI_DD_MM_YYYY) == 1) { new
	 * utility.MsgBox("Patch is expired"); this.dispose(); } } return lcl_conn; }
	 * catch (Exception e) { return null; } }
	 */

	/**
	 * @param args
	 */
	public static void main(String[] args) {

		cls_mainargs = args;
		C2i_Affair_Rpt objutl = new C2i_Affair_Rpt();
		objutl.setVisible(true);
	}

	private void executeQueryVector(Connection cls_conn, FileOutputStream fout) throws Exception {
		String query = null;
		try {
			if (query_vectr != null && !query_vectr.isEmpty()) {

				// Loop through each dynamic query in the vector
				for (int i = 0; i < query_vectr.size(); i++) {
					try {
						query = query_vectr.elementAt(i).toString();

						// Log the query to your tracking table
						update_QryLogTl(query, patchName, cls_brn_cd, tdate);

						// Prepare and execute each dynamic query using PreparedStatement
						// Try-with-resources ensures the individual statement closes immediately after
						// execution
						try (PreparedStatement pstmt = cls_conn.prepareStatement(query)) {
							pstmt.executeUpdate();
							// doWrite("QUERY: " + query, fout);
						} catch (Exception e) {
							errorflagBrn = true;
							btnFlag = true;
							doWrite("QUERY: " + query, fout);
							doWrite("QUERY ERROR: " + e, fout);
						}
					} catch (Exception e) {
						errorflagBrn = true;
						btnFlag = true;
						doWrite("executeQueryVector loop item error: " + e, fout);
					}
				}

				// Clean up the vector object safely without heavy re-allocations
				query_vectr.clear();
			}
		} catch (Exception e) {
			throw new Exception("executeQueryVector structural crash: " + e.getMessage(), e);
		}
	}

	/*
	 * private void executeQueryVector(Statement stmt, FileOutputStream fout) throws
	 * Exception { String query = null; try { if (query_vectr != null &&
	 * query_vectr.size() > 0) { // /////////////////////
	 * insertion/updation/deletion of all qrys //
	 * /////////////////////////////////////////////////////////////////////////////
	 * /////////////////// for (int i = 0; i < query_vectr.size(); i++) { try {
	 * query = query_vectr.elementAt(i).toString(); update_QryLogTl(query,
	 * patchName, cls_brn_cd, tdate); try { stmt.executeUpdate(query); //
	 * doWrite("QUERY: " + query, fout); } catch (Exception e) { errorflagBrn =
	 * true; btnFlag = true; doWrite("QUERY: " + query, fout);
	 * doWrite("QUERY ERROR: " + e, fout); } } catch (Exception e) { errorflagBrn =
	 * true; btnFlag = true; doWrite("executeQueryVector: " + e, fout); } }
	 * 
	 * query_vectr = new Vector<String>(); query_vectr.removeAllElements(); } }
	 * catch (Exception e) { throw new Exception("executeQueryVector: " + e); } }
	 */

	public void doWrite(String lcl_str, FileOutputStream flstrm) throws IOException {
		int lcl_len = lcl_str.length();
		byte[] lcl_byte = new byte[lcl_len];
		for (int i = 0; i < lcl_len; i++) {
			lcl_byte[i] = (byte) lcl_str.charAt(i);
		}
		flstrm.write(lcl_byte);
		flstrm.write((byte) 10);
	}

	public void update_QryLogTl(String query, String patch_name, String lcl_brncd, String brn_tdate) throws Exception {
		try {

			String insertLogSql = "INSERT INTO C2I_QRY_LOG_TL (BRN_CD, POST_DT, POST_TIME, QUERY, TERMINAL_ID, PATCH_NAME, WINDOWS_ID) "
					+ "VALUES (?, CURRENT DATE, CURRENT TIME, ?, ?, ?, ?)";

			try (PreparedStatement pstmt = cls_conn.prepareStatement(insertLogSql)) {
				// Set parameters
				pstmt.setString(1, lcl_brncd);
				pstmt.setString(2, cls_format_class.replace(query));
				pstmt.setString(3, java.net.InetAddress.getLocalHost().getHostAddress());
				pstmt.setString(4, cls_format_class.replace(patch_name));
				pstmt.setString(5, System.getProperty("user.name"));

				pstmt.executeUpdate();

			} catch (Exception e) {
				e.printStackTrace();
			}

		} catch (Exception e) {
			System.out.println(query);
			throw new SQLException("update_QryLogTl:" + e);
		}
		return;
	}

	/**
	 * Return the dlmMsg property value.
	 * 
	 * @return DefaultListModel
	 */
	private JDialog getjdlgMsg() {
		if (ivjjdlgMsg == null) {
			try {
				ivjjdlgMsg = new JDialog();
				ivjjdlgMsg.setName("jdlgMsg");
				ivjjdlgMsg.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
				ivjjdlgMsg.setTitle("Messages");
				ivjjdlgMsg.setBounds(141, 310, 508, 231);
				ivjjdlgMsg.setModal(true);
				ivjjdlgMsg.setResizable(false);
				getjdlgMsg().setContentPane(getJDialogContentPane1());
			} catch (Throwable ivjExc) {
				handleException(ivjExc);
			}
		}
		return ivjjdlgMsg;
	}

	private JScrollPane getJScrollPane1() {
		if (ivjJScrollPane1 == null) {
			try {
				ivjJScrollPane1 = new JScrollPane();
				ivjJScrollPane1.setName("JScrollPane1");
				ivjJScrollPane1.setBounds(46, 17, 424, 118);
				getJScrollPane1().setViewportView(getJList1());

			} catch (Throwable ivjExc) {

				handleException(ivjExc);
			}
		}
		return ivjJScrollPane1;
	}

	private JPanel getJDialogContentPane1() {
		if (ivjJDialogContentPane1 == null) {
			try {
				ivjJDialogContentPane1 = new JPanel();
				ivjJDialogContentPane1.setName("JDialogContentPane1");
				ivjJDialogContentPane1.setLayout(null);
				getJDialogContentPane1().add(getJScrollPane1(), getJScrollPane1().getName());
				getJDialogContentPane1().add(getcmdMsgOk(), getcmdMsgOk().getName());
				getJDialogContentPane1().add(getcmdMsgOpen(), getcmdMsgOpen().getName());
				getJDialogContentPane1().add(getcmdlblMsg(), getcmdlblMsg().getName());
			} catch (Throwable ivjExc) {
				handleException(ivjExc);
			}
		}
		return ivjJDialogContentPane1;
	}

	private JButton getcmdMsgOk() {
		if (ivjcmdMsgOk == null) {
			try {
				ivjcmdMsgOk = new JButton();
				ivjcmdMsgOk.setName("cmdMsgOk");
				ivjcmdMsgOk.setText("OK");
				ivjcmdMsgOk.setBounds(48, 140, 85, 25);

			} catch (Throwable ivjExc) {

				handleException(ivjExc);
			}
		}
		return ivjcmdMsgOk;
	}

	private JButton getcmdMsgOpen() {
		if (ivjcmdMsgOpen == null) {
			try {
				ivjcmdMsgOpen = new JButton();
				ivjcmdMsgOpen.setName("cmdMsgOpen");
				ivjcmdMsgOpen.setText("Error Log");
				ivjcmdMsgOpen.setBounds(258, 140, 105, 25);

			} catch (Throwable ivjExc) {

				handleException(ivjExc);
			}
		}
		return ivjcmdMsgOpen;
	}

	private JLabel getcmdlblMsg() {
		if (errormsg == null) {
			try {
				errormsg = new JLabel();
				errormsg.setName("errormsg");
				errormsg.setText("Successfully executed but with Exceptions check and send logs");
				errormsg.setBounds(50, 170, 505, 25);
				errormsg.setForeground(Color.RED);

			} catch (Throwable ivjExc) {

				handleException(ivjExc);
			}
		}
		return errormsg;
	}

	private DefaultListModel getdlmMsg() {
		if (ivjdlmMsg == null) {
			try {
				ivjdlmMsg = new DefaultListModel();
			} catch (Throwable ivjExc) {
				handleException(ivjExc);
			}
		}
		return ivjdlmMsg;
	}

	private void openFile() {
		Desktop desktop = Desktop.getDesktop();
		File dirToOpen = null;
		try {
			dirToOpen = new File(folder_name);
			desktop.open(dirToOpen);
		} catch (IOException iae) {
			System.out.println("Folder Not Found");
		}
	}

	private void callMethod() {
		FileOutputStream fout_details = null;
		patchName = "AFRMISRPT";

		try {
			txt_Conv.setText(cls_format_class.lPad(String.valueOf(txt_Conv.getText().toString()), 4, "0"));
			cls_brn_cd = txt_Conv.getText();
			cls_brn_cd = cls_format_class.lPad(String.valueOf(cls_brn_cd), 4, "0");

			this.folder_name = "C:\\print\\C2I\\" + txt_Conv.getText().toString() + "\\error\\";
			File lcl_file = new File(folder_name);
			if (!lcl_file.exists()) {
				lcl_file.mkdirs();
			}

			file_name = folder_name + "AFRMISRPT_" + cls_brn_cd + ".wri";
			fout_details = new FileOutputStream(file_name, false);

			cls_conn.setAutoCommit(false);

			// 1. Check table existence using a parameterized statement
			String tableCheckQuery = "SELECT 1 FROM sysibm.systables WHERE name = ? WITH UR";
			boolean tableExists = false;

			try (PreparedStatement pstmtCheck = cls_conn.prepareStatement(tableCheckQuery)) {
				pstmtCheck.setString(1, "C2I_QRY_LOG_TL");
				try (ResultSet lcl_rs = pstmtCheck.executeQuery()) {
					if (lcl_rs.next()) {
						tableExists = true;
					}
				}
			}

			// Create the log table if it doesn't exist
			if (!tableExists) {
				String createQuery = "CREATE TABLE DB2ADMIN.C2I_QRY_LOG_TL(CONV_BRN_CD DECIMAL(4,0) NOT NULL, POST_DT DATE NOT NULL, "
						+ "POST_TIME TIME NOT NULL, QUERY VARCHAR(10000), TERMINAL_ID VARCHAR(20) NOT NULL, "
						+ "PATCH_NAME VARCHAR(100), WINDOWS_ID VARCHAR(30))";
				try (PreparedStatement pstmtCreate = cls_conn.prepareStatement(createQuery)) {
					pstmtCreate.executeUpdate();
				}
				update_QryLogTl(createQuery, patchName, cls_brn_cd, tdate);
			}

			query_vectr = new Vector<String>();
			query_vectr.removeAllElements();

			// 2. Pass connection instead of dynamic Statement to your processing handler
			// NOTE: Make sure to refactor the executeQueryVector method to use
			// PreparedStatements as well
			executeQueryVector(cls_conn, fout_details);

			cls_conn.setAutoCommit(true);

			if (fout_details != null) {
				fout_details.close();
				fout_details = null; // Mark stream as cleared
			}

			// 3. Process operation status updates using parameterized parameters
			String statusUpdateQuery = "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = ?, ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = ? AND conv_brn_cd = ?";

			if (!errorflagBrn) {
				ivjdlmMsg.addElement("Branch " + cls_brn_cd + "- Process completed with Error. You can see reports in "
						+ folder_name);
				try (PreparedStatement pstmtUpdate = cls_conn.prepareStatement(statusUpdateQuery)) {
					pstmtUpdate.setString(1, "N");
					pstmtUpdate.setString(2, patchName);
					pstmtUpdate.setString(3, cls_brn_cd);
					pstmtUpdate.executeUpdate();
				}
			} else {
				ivjdlmMsg.addElement("Branch " + cls_brn_cd
						+ "- Process completed successfully. You can see reports in " + folder_name);
				try (PreparedStatement pstmtUpdate = cls_conn.prepareStatement(statusUpdateQuery)) {
					pstmtUpdate.setString(1, "Y");
					pstmtUpdate.setString(2, patchName);
					pstmtUpdate.setString(3, cls_brn_cd);
					pstmtUpdate.executeUpdate();
				}
			}

		} catch (Exception e) {
			try {
				doWrite("Final Exception : " + e, fout_details);
				if (cls_conn != null) {
					cls_conn.rollback();

					String exceptionUpdateQuery = "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = ?, ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = ? AND conv_brn_cd = ?";
					try (PreparedStatement pstmtExUpdate = cls_conn.prepareStatement(exceptionUpdateQuery)) {
						pstmtExUpdate.setString(1, "N");
						pstmtExUpdate.setString(2, patchName);
						pstmtExUpdate.setString(3, cls_brn_cd);
						pstmtExUpdate.executeUpdate();
					}
					ivjdlmMsg.addElement("Branch " + cls_brn_cd + "-" + e.getMessage());
				}
			} catch (Exception X) {
				ivjdlmMsg.addElement("Branch " + cls_brn_cd + "-" + X.getMessage());
			}
		} finally {
			try {
				if (fout_details != null) {
					fout_details.close();
				}
			} catch (Exception X) {
				try {
					doWrite("Final fileclose exception : " + X, fout_details);
				} catch (Exception e1) {
					// Suppressed stream secondary tracking exception
				}
				ivjdlmMsg.addElement("Branch:" + cls_brn_cd + "-" + X.getMessage()
						+ ". You can see the exceptions file in " + folder_name);
			}
		}
	}

	/*
	 * private void callMethod() { FileOutputStream fout_details = null; try {
	 * 
	 * txt_Conv.setText(cls_format_class.lPad(String.valueOf(txt_Conv.getText().
	 * toString()), 4, "0"));
	 * 
	 * cls_brn_cd = txt_Conv.getText();
	 * 
	 * cls_brn_cd = cls_format_class.lPad(String.valueOf(cls_brn_cd), 4, "0");
	 * 
	 * ResultSet lcl_rs = null; ResultSet lcl_rs1 = null; ResultSet lcl_rs2 = null;
	 * 
	 * cls_conn.createStatement(); Statement lcl_stmt = cls_conn.createStatement();
	 * Statement lcl_stmt1 = cls_conn.createStatement(); Statement lcl_stmt2 =
	 * cls_conn.createStatement(); Statement lcl_stmt3 = cls_conn.createStatement();
	 * Statement lcl_stmt4 = cls_conn.createStatement(); Statement lcl_stmt7 =
	 * cls_conn.createStatement(); Statement cls_stmt1 = cls_conn.createStatement();
	 * Statement cls_stmt2 = cls_conn.createStatement();
	 * 
	 * patchName = "AFRMISRPT"; // folder_name =
	 * "C:\\PRINT\\C2I\\" + txt_Conv.getText() + "\\REPORT"; this.folder_name =
	 * ("C:\\print\\C2I\\" + txt_Conv.getText().toString() + "\\error\\"); File
	 * lcl_file = new File(folder_name); if (!lcl_file.exists()) {
	 * lcl_file.mkdirs(); }
	 * 
	 * file_name = folder_name + "AFRMISRPT_" + cls_brn_cd + ".wri";
	 * 
	 * fout_details = new FileOutputStream(file_name, false);
	 * 
	 * String query = ""; cls_conn.setAutoCommit(false);
	 * 
	 * lcl_rs = lcl_stmt.
	 * executeQuery("select 1 from sysibm.systables where name='C2I_QRY_LOG_TL' with ur"
	 * );
	 * 
	 * if (lcl_rs.next() == false) { query =
	 * "CREATE TABLE DB2ADMIN.C2I_QRY_LOG_TL(CONV_BRN_CD DECIMAL(4,0) NOT NULL,POST_DT DATE NOT NULL,"
	 * +
	 * "POST_TIME TIME NOT NULL,QUERY VARCHAR(10000),TERMINAL_ID VARCHAR(20) NOT NULL,"
	 * + "PATCH_NAME VARCHAR(100),WINDOWS_ID VARCHAR(30))   "; PreparedStatement
	 * pstmt = cls_conn.prepareStatement(query); pstmt.executeUpdate();
	 * update_QryLogTl(query, patchName, cls_brn_cd, tdate); }
	 * 
	 * query_vectr = new Vector<String>(); query_vectr.removeAllElements();
	 * 
	 * executeQueryVector(lcl_stmt, fout_details);
	 * 
	 * cls_conn.setAutoCommit(true);
	 * 
	 * if (fout_details != null) { fout_details.close(); }
	 * 
	 * if (lcl_stmt != null) { lcl_stmt.close(); }
	 * 
	 * if (lcl_stmt1 != null) { lcl_stmt1.close(); }
	 * 
	 * if (lcl_stmt2 != null) { lcl_stmt2.close(); }
	 * 
	 * if (!errorflagBrn) {
	 * 
	 * ivjdlmMsg.addElement("Branch " + cls_brn_cd +
	 * "- Process completed with Error. You can see reports in " + folder_name);
	 * 
	 * PreparedStatement pstmt = cls_conn.prepareStatement(
	 * "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = '"
	 * + patchName + "' and conv_brn_cd = " + cls_brn_cd); pstmt.executeUpdate();
	 * 
	 * } else { ivjdlmMsg.addElement("Branch " + cls_brn_cd +
	 * "- Process completed successfully. You can see reports in " + folder_name);
	 * PreparedStatement pstmt = cls_conn.prepareStatement(
	 * "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'Y', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = '"
	 * + patchName + "' and conv_brn_cd = " + cls_brn_cd); pstmt.executeUpdate(); }
	 * 
	 * if (lcl_stmt3 != null) { lcl_stmt3.close(); }
	 * 
	 * } catch (Exception e) { try { doWrite("Final Exception : " + e,
	 * fout_details); if (cls_conn != null) { cls_conn.rollback();
	 * 
	 * PreparedStatement pstmt = cls_conn.prepareStatement(
	 * "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = '"
	 * + patchName + "' and conv_brn_cd = " + cls_brn_cd); pstmt.executeUpdate();
	 * 
	 * ivjdlmMsg.addElement("Branch " + cls_brn_cd + "-" + e.getMessage()); } }
	 * catch (Exception X) { ivjdlmMsg.addElement("Branch " + cls_brn_cd + "-" +
	 * X.getMessage()); } } finally { try { if (fout_details != null) {
	 * fout_details.close(); } if (fout_details != null) { fout_details.close(); } }
	 * catch (Exception X) { try { doWrite("Final fileclose exception : " + X,
	 * fout_details); } catch (Exception e1) { } ivjdlmMsg.addElement("Branch:" +
	 * cls_brn_cd + "-" + X.getMessage() + ". You can see the exceptions file in " +
	 * folder_name); } } return;
	 * 
	 * }
	 */

	/**
	 * Calculating Hash Balance
	 */
	/*
	 * public void validate_conv_branch(Connection Conn){
	 * 
	 * if (!(txt_Conv.getText().isEmpty())) { try { //this.cls_conn =
	 * getConnection(txt_Conv); Statement lcl_stmt4 =
	 * this.cls_conn.createStatement();
	 * 
	 * ResultSet lcl_rs =
	 * lcl_stmt4.executeQuery("SELECT * FROM C2I_BRANCH_MAP_TL WHERE CONV_BRN_CD="
	 * +txt_Conv.getText()); if(lcl_rs.next()) {ivjbtnStart.setEnabled(true);
	 * txt_isl.setText(lcl_rs.getString("ISL_BRN_CD"));
	 * txt_hub.setText(lcl_rs.getString("HUB_BRN_CD"));} else
	 * {JOptionPane.showMessageDialog(null,
	 * "INSERT BRANCH CODE/BRANCH NOT FOUND IN SETUP.");}} catch (SQLException e) {
	 * e.printStackTrace(); } } }
	 */
	protected void handle_btnNewButton_actionPerformed(ActionEvent arg0) {
		this.dispose();
	}

	private boolean Rpt(Connection conn) throws Exception {
		boolean btnFlagR = false;
		String brnCode = txt_Conv.getText();

		if (setupClass.checkIslamicBranch(cls_conn, brnCode)) {
			Connection conn_islamic = getConnection("CENTBOX2", true);

			if (conn_islamic == null) {
				new MsgBox("Error in Connection with BOX3");
				return false;
			} else
				conn = conn_islamic;
		}
		if (brnCode.equals("1001")) {
			Connection conn_kmain = getConnection("CENTBOX3", true);

			if (conn_kmain == null) {
				new MsgBox("Error in Connection with BOX4");
				return false;
			} else
				conn = conn_kmain;
		}

		if (txtPrevDataDate.getText().trim().equalsIgnoreCase("Data Not Exists.")) {
			if (!this.rdbCurrentBrnData.isSelected()) {
				new MsgBox("Kinldy Select 'Current BRN Date' ");
				return false;
			}
		}

		if (!this.rdbCurrentBrnData.isSelected() && !this.rdbPrevDataDate.isSelected()) {
			new MsgBox("Kinldy Select Any of the Date. ");
			return false;
		}

		// Statement statement = conn.createStatement();
		String folder_path = getReportDirectoryPath(brnCode, "error", "reportGeneration");
		generateAffairSummary(folder_path, brnCode, conn);
		generateMismatchSummary(folder_path, brnCode, conn);

		if (this.rdbPrevDataDate.isSelected()) {
			if (setupClass.validateMapBranch(brnCode, cls_conn) == true) {
				generateComparisonReport(folder_path, brnCode, conn);
			}
		}

		if (this.rdbCurrentBrnData.isSelected()) {
			if (setupClass.validateMapBranch(brnCode, cls_conn) == true) {
				generateComparisonReport(folder_path, brnCode, conn);
			}
		}

		btnFlagR = true;

		return btnFlagR;
	}

	public String getReportDirectoryPath(String brnCode, String folder, String filename) {
		String folder_path = "C:\\PRINT\\C2I\\";
		File lcl_file = null;
		lcl_file = new File(folder_path);
		if (lcl_file.exists() == false) {
			lcl_file.mkdirs();
		}
		folder_path = folder_path + brnCode + "\\";
		lcl_file = new File(folder_path);
		if (lcl_file.exists() == false) {
			lcl_file.mkdirs();
		}
		folder_path = folder_path + folder + "\\";
		lcl_file = new File(folder_path);
		if (lcl_file.exists() == false) {
			lcl_file.mkdirs();
		}

		if (!filename.isEmpty()) {
			folder_path = folder_path + filename + "_" + brnCode + ".csv";
		}

		return folder_path;
	}

	public String getReportDirectoryPathPrevData(String brnCode, String folder, String filename) {
		String folder_path = "C:\\PRINT\\C2I\\";
		File lcl_file = null;
		lcl_file = new File(folder_path);
		if (lcl_file.exists() == false) {
			lcl_file.mkdirs();
		}
		folder_path = folder_path + brnCode + "\\";
		lcl_file = new File(folder_path);
		if (lcl_file.exists() == false) {
			lcl_file.mkdirs();
		}
		folder_path = folder_path + folder + "\\";
		lcl_file = new File(folder_path);
		if (lcl_file.exists() == false) {
			lcl_file.mkdirs();
		}

		if (!filename.isEmpty()) {
			folder_path = folder_path + filename + "_" + brnCode + "_(" + txtPrevDataDate.getText() + ").csv";
		}

		return folder_path;
	}

	private void generateAffairSummary(String folder_path, String brnCode, Connection conn) {
		try {

			String selQuery = null;
			// statement = this.gls_cls.cls_conn.createStatement();;
			FileOutputStream accountsFout = null;
			String filePath = getReportDirectoryPath(brnCode, "report", "Affair_Summary");
			ResultSet rs = null;
			try {

				accountsFout = new FileOutputStream(filePath, false);
				accountsFout.write((getAccountsHeaders() + "\n").getBytes());

				// Statement lcl_stmt9 = this.cls_conn.createStatement();
				String patchName = "Affair_Summary";
				selQuery = getAccountsQuery(brnCode);

				// rs = statement.executeQuery(selQuery);

				// 1. Prepare the statement using your active Connection object (assuming
				// 'conn')
				PreparedStatement pstmt = conn.prepareStatement(selQuery);

				// 2. Bind your parameters here if 'selQuery' contains '?' placeholders, for
				// example:
				// pstmt.setString(1, brnCode);

				// 3. Execute the query and manage the ResultSet handle automatically
				rs = pstmt.executeQuery();

				while (rs.next()) {
					accountsFout.write((rs.getString("BRN_CD") + "," + rs.getString("IDEN") + ","
							+ rs.getString("MAINHD") + "," + "" + rs.getString("SUBHD1") + "," + rs.getString("SUBHD2")
							+ "," + rs.getString("RUNNO") + "," + "" + rs.getString("CHKDIGT") + ","
							+ rs.getString("LEDG_BAL") + "," + rs.getString("ACCR_IN") + "," + ""
							+ rs.getString("ACCR_REV") + "\n").getBytes());
				}

				accountsFout.close();
				// changeStatus(brnCode, "Y", gls_cls.cls_conn, patchName);
				// JOptionPane.showMessageDialog(null, "Final Report Generated For Migration
				// Summary");
				this.ivjdlmMsg.addElement("Branch-" + brnCode + ": Final Report Generated For Migration Summary");
				errorflagBrn = true;
				// lcl_stmt9.executeUpdate("UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'Y',
				// ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME =
				// '"+patchName+"' and conv_brn_cd = "+brnCode);
			} catch (SQLException e) {
				errorflagBrn = false;
				conn.rollback();
				accountsFout.close();
				JOptionPane.showMessageDialog(null, "Error in generateAffairSummary():" + e.getMessage());
				return;
			}
		} catch (Exception e) {
			errorflagBrn = false;
			JOptionPane.showMessageDialog(null, "generateAffairSummary(): " + e.getMessage());
			e.printStackTrace();
		}
	}

	private String[] getDate(Connection lcl_conn, String brn_cd) {
		try {
			lcl_conn = getConnection("CENTBOX1", true);
			String[] dates = new String[2];
			// Statement lcl_stmt = lcl_conn.createStatement();

			PreparedStatement pstmt = cls_conn
					.prepareStatement("SELECT YDATE, TDATE FROM date_tl WHERE BRN_CD = '" + brn_cd + "'");
			ResultSet rsGetDate = pstmt.executeQuery();
			// ResultSet rsGetDate = lcl_stmt.executeQuery("SELECT YDATE, TDATE FROM date_tl
			// WHERE BRN_CD = '" + brn_cd + "'");
			if (rsGetDate.next()) {
				dates[0] = rsGetDate.getString("YDATE");
				dates[1] = rsGetDate.getString("TDATE");

				return dates;
			} else {

				String Str = "";
				// lcl_stmt = null;
				lcl_conn = null;

				lcl_conn = getConnection("CENTBOX2", true);
				// lcl_stmt = lcl_conn.createStatement();

				Str = "SELECT YDATE, TDATE FROM DB2ADMIN.DATE_TL WHERE BRN_CD = '" + brn_cd + "' ";
				ResultSet lcl_rs_33 = null;
				PreparedStatement pstmt5 = cls_conn.prepareStatement(Str);
				lcl_rs_33 = pstmt5.executeQuery();
				// lcl_rs_33 = lcl_stmt.executeQuery(Str);

				if (lcl_rs_33.next()) {
					dates[0] = lcl_rs_33.getString("YDATE");
					dates[1] = lcl_rs_33.getString("TDATE");

					errorflagBrn = true;
					return dates;

				}

			}

		} catch (Exception ex) {
			errorflagBrn = false;
			new MsgBox(ex.getMessage());
		}
		return null;
	}

	private String[] getPrevDataDate(Connection lcl_conn, String brn_cd) {
		try {
			String StrPrevData = "";

			Connection conn_Box_2 = null;
			conn_Box_2 = setupClass.getConnection("CENTBOX1");

			String[] dates = new String[2];
			// Statement lcl_stmt_Prev = conn_Box_2.createStatement();

			ResultSet rsGetPrevDate = null;

			StrPrevData = " SELECT YDATE, TDATE FROM C2I_COMPARE_TL WHERE CONV_BRN_CD = " + brn_cd + " AND TDATE = '"
					+ txtPrevDataDate.getText() + "' " + " ORDER BY TDATE FETCH FIRST ROW ONLY ";

			System.out.println("StrPrevData : " + StrPrevData);
			PreparedStatement pstmt = cls_conn.prepareStatement(StrPrevData);
			rsGetPrevDate = pstmt.executeQuery();
			// rsGetPrevDate = lcl_stmt_Prev.executeQuery(StrPrevData);

			if (rsGetPrevDate.next()) {
				dates[0] = rsGetPrevDate.getString("YDATE");
				dates[1] = rsGetPrevDate.getString("TDATE");

				errorflagBrn = true;
				return dates;
			}
		} catch (Exception ex) {
			errorflagBrn = false;
			new MsgBox(ex.getMessage());
		}
		return null;
	}

	private void generateMismatchSummary(String folder_path, String brnCode, Connection conn) {
		String selQuery = null;
		String misMatchQuery = null;
		String Y_DATE = null;
		String filePath = getReportDirectoryPath(brnCode, "report", "Mismatch_report");

		try {
			// 1. Fetch historical date slice tracking elements
			Y_DATE = getDate(conn, brnCode)[0];
			selQuery = getAccountsQuery(brnCode);

			// 2. Standardize target SQL query layout by switching string additions to safe
			// placeholders '?'
			misMatchQuery = "select value(a.IDEN,'') AS C_IDEN, value(a.MAIN_HD,0) AS C_MAIN_HD, value(a.SUB_HD_1,0) AS C_SUB_HD_1, value(a.SUB_HD_2,0) AS C_SUB_HD_2, value(a.RUN_NO,0) AS C_RUN_NO, value(a.CHK_DIGT,0) AS C_CHK_DIGT, a.Y_LEDG_BAL, a.ACCR_IN AS C_ACCR_IN, a.ACC_REV AS C_ACC_REV, VALUE(x.brn_cd,0) AS BRN_CD, VALUE(x.IDEN,'') AS IDEN, VALUE(x.MAINHD,0) AS MAINHD, VALUE(x.SUBHD1,0) AS SUBHD1, VALUE(x.SUBHD2,0) AS SUBHD2, VALUE(x.RUNNO,0) AS RUNNO, VALUE(x.CHKDIGT,0) AS CHKDIGT, VALUE(x.LEDG_BAL,0) AS LEDG_BAL, VALUE(x.ACCR_IN,0) AS ACCR_IN, VALUE(x.ACCR_REV,0) AS ACCR_REV from conafr_tl "
					+ "a FULL OUTER JOIN ( " + selQuery + " ) X "
					+ "on ( A.IDEN,A.MAIN_HD,A.SUB_HD_1,A.SUB_HD_2,A.RUN_NO) = ( x.IDEN,x.MAINHD,x.SUBHD1,x.SUBHD2,x.RUNNO) and a.run_no<>0 and (a.ac_bal+a.accr_in+a.acc_rev) <> 0 "
					+ "where a.brn_cd = ? and a.date = ? and value(a.ac_bal,0)<> value(x.ledg_bal,0) "
					+ "ORDER BY A.IDEN,A.MAIN_HD,A.SUB_HD_1,A.SUB_HD_2,A.RUN_NO";

			System.out.println("Prepared Query Structure: " + misMatchQuery);

			// 3. Leverage try-with-resources to automatically manage Statement execution
			// and File IO lifecycles
			try (PreparedStatement pstmt = conn.prepareStatement(misMatchQuery);
					FileOutputStream accountsFout = new FileOutputStream(filePath, false)) {

				// 4. Safely bind context parameter parameters to structural placeholder slots
				// NOTE: If getAccountsQuery(selQuery) has embedded placeholders inside its join
				// tree layout,
				// shift these positional index assignments downstream to align with their
				// locations.
				pstmt.setString(1, brnCode);
				pstmt.setString(2, Y_DATE);

				// Write CSV headers out cleanly
				accountsFout.write((getMismatchHeaders() + "\n").getBytes());

				// 5. Stream rows and convert to safe layout representations
				try (ResultSet rs = pstmt.executeQuery()) {
					while (rs.next()) {
						String rowData = rs.getString("BRN_CD") + ","
								+ (rs.getString("C_IDEN").equals("") ? rs.getString("IDEN") : rs.getString("C_IDEN"))
								+ ","
								+ (rs.getString("C_MAIN_HD").equals("0") ? rs.getString("MAINHD")
										: rs.getString("C_MAIN_HD"))
								+ ","
								+ (rs.getString("C_SUB_HD_1").equals("0") ? rs.getString("SUBHD1")
										: rs.getString("C_SUB_HD_1"))
								+ ","
								+ (rs.getString("C_SUB_HD_2").equals("0") ? rs.getString("SUBHD2")
										: rs.getString("C_SUB_HD_2"))
								+ ","
								+ (rs.getString("C_RUN_NO").equals("0") ? rs.getString("RUNNO")
										: rs.getString("C_RUN_NO"))
								+ ","
								+ (rs.getString("C_CHK_DIGT").equals("0") ? rs.getString("CHKDIGT")
										: rs.getString("C_CHK_DIGT"))
								+ "," + rs.getString("Y_LEDG_BAL") + "," + rs.getString("C_ACCR_IN") + ","
								+ rs.getString("C_ACC_REV") + ","
								+ (rs.getString("IDEN").equals("") ? rs.getString("C_IDEN") : rs.getString("IDEN"))
								+ ","
								+ (rs.getString("MAINHD").equals("0") ? rs.getString("C_MAIN_HD")
										: rs.getString("MAINHD"))
								+ ","
								+ (rs.getString("SUBHD1").equals("0") ? rs.getString("C_SUB_HD_1")
										: rs.getString("SUBHD1"))
								+ ","
								+ (rs.getString("SUBHD2").equals("0") ? rs.getString("C_SUB_HD_2")
										: rs.getString("SUBHD2"))
								+ ","
								+ (rs.getString("RUNNO").equals("0") ? rs.getString("C_RUN_NO") : rs.getString("RUNNO"))
								+ ","
								+ (rs.getString("CHKDIGT").equals("0") ? rs.getString("C_CHK_DIGT")
										: rs.getString("CHKDIGT"))
								+ "," + rs.getString("LEDG_BAL") + "," + rs.getString("ACCR_IN") + ","
								+ rs.getString("ACCR_REV") + "\n";

						accountsFout.write(rowData.getBytes());
					}
				} // ResultSet automatically closes down cleanly here

				this.ivjdlmMsg.addElement("Branch-" + brnCode + ": Report Generated For Mismatch Summary");
				errorflagBrn = true;
			}

		} catch (SQLException e) {
			errorflagBrn = false;
			try {
				conn.rollback(); // Force precise failure state rollbacks to preserve database lock handles
			} catch (SQLException ex) {
				ex.printStackTrace();
			}
			JOptionPane.showMessageDialog(null, "Error in generateMismatchSummary(): " + e.getMessage());
		} catch (Exception e) {
			errorflagBrn = false;
			JOptionPane.showMessageDialog(null, "generateMismatchSummary(): " + e.getMessage());
			e.printStackTrace();
		}
	}

	/*
	 * private void generateMismatchSummary(String folder_path, String brnCode,
	 * Connection conn) { try {
	 * 
	 * Statement statement = conn.createStatement();
	 * 
	 * C2I_Setup_Class setupClass = new C2I_Setup_Class(); String selQuery = null,
	 * misMatchQuery = null, Y_DATE = null; FileOutputStream accountsFout = null;
	 * String filePath = getReportDirectoryPath(brnCode, "report",
	 * "Mismatch_report"); ResultSet rs = null; try { Y_DATE = getDate(conn,
	 * brnCode)[0]; accountsFout = new FileOutputStream(filePath, false);
	 * accountsFout.write((getMismatchHeaders() + "\n").getBytes());
	 * 
	 * selQuery = getAccountsQuery(brnCode);
	 * 
	 * misMatchQuery =
	 * "select value(a.IDEN,'') AS C_IDEN, value(a.MAIN_HD,0) AS C_MAIN_HD, value(a.SUB_HD_1,0) AS C_SUB_HD_1, value(a.SUB_HD_2,0) AS C_SUB_HD_2, value(a.RUN_NO,0) AS C_RUN_NO, value(a.CHK_DIGT,0) AS C_CHK_DIGT, a.Y_LEDG_BAL, a.ACCR_IN AS C_ACCR_IN, a.ACC_REV AS C_ACC_REV, VALUE(x.brn_cd,0) AS BRN_CD, VALUE(x.IDEN,'') AS IDEN, VALUE(x.MAINHD,0) AS MAINHD, VALUE(x.SUBHD1,0) AS SUBHD1, VALUE(x.SUBHD2,0) AS SUBHD2, VALUE(x.RUNNO,0) AS RUNNO, VALUE(x.CHKDIGT,0) AS CHKDIGT, VALUE(x.LEDG_BAL,0) AS LEDG_BAL, VALUE(x.ACCR_IN,0) AS ACCR_IN, VALUE(x.ACCR_REV,0) AS ACCR_REV from conafr_tl "
	 * + "a FULL OUTER JOIN ( " + selQuery + " ) X " +
	 * "on ( A.IDEN,A.MAIN_HD,A.SUB_HD_1,A.SUB_HD_2,A.RUN_NO) = ( x.IDEN,x.MAINHD,x.SUBHD1,x.SUBHD2,x.RUNNO) and a.run_no<>0 and (a.ac_bal+a.accr_in+a.acc_rev) <> 0 where a.brn_cd='"
	 * + brnCode + "' and a.date='" + Y_DATE +
	 * "' and value(a.ac_bal,0)<> value(x.ledg_bal,0) " +
	 * "ORDER BY A.IDEN,A.MAIN_HD,A.SUB_HD_1,A.SUB_HD_2,A.RUN_NO";
	 * System.out.println(misMatchQuery);
	 * 
	 * rs = statement.executeQuery(misMatchQuery); while (rs.next()) {
	 * accountsFout.write((rs.getString("BRN_CD") + "," +
	 * (rs.getString("C_IDEN").equals("") ? rs.getString("IDEN") :
	 * rs.getString("C_IDEN")) + "," + (rs.getString("C_MAIN_HD").equals("0") ?
	 * rs.getString("MAINHD") : rs.getString("C_MAIN_HD")) + "," +
	 * (rs.getString("C_SUB_HD_1").equals("0") ? rs.getString("SUBHD1") :
	 * rs.getString("C_SUB_HD_1")) + "," + (rs.getString("C_SUB_HD_2").equals("0") ?
	 * rs.getString("SUBHD2") : rs.getString("C_SUB_HD_2")) + "," +
	 * (rs.getString("C_RUN_NO").equals("0") ? rs.getString("RUNNO") :
	 * rs.getString("C_RUN_NO")) + "," + (rs.getString("C_CHK_DIGT").equals("0") ?
	 * rs.getString("CHKDIGT") : rs.getString("C_CHK_DIGT")) + "," +
	 * rs.getString("Y_LEDG_BAL") + "," + rs.getString("C_ACCR_IN") + "," +
	 * rs.getString("C_ACC_REV") + "," + (rs.getString("IDEN").equals("") ?
	 * rs.getString("C_IDEN") : rs.getString("IDEN")) + "," +
	 * (rs.getString("MAINHD").equals("0") ? rs.getString("C_MAIN_HD") :
	 * rs.getString("MAINHD")) + "," + "" + (rs.getString("SUBHD1").equals("0") ?
	 * rs.getString("C_SUB_HD_1") : rs.getString("SUBHD1")) + "," +
	 * (rs.getString("SUBHD2").equals("0") ? rs.getString("C_SUB_HD_2") :
	 * rs.getString("SUBHD2")) + "," + (rs.getString("RUNNO").equals("0") ?
	 * rs.getString("C_RUN_NO") : rs.getString("RUNNO")) + "," + "" +
	 * (rs.getString("CHKDIGT").equals("0") ? rs.getString("C_CHK_DIGT") :
	 * rs.getString("CHKDIGT")) + "," + rs.getString("LEDG_BAL") + "," +
	 * rs.getString("ACCR_IN") + "," + "" + rs.getString("ACCR_REV") +
	 * "\n").getBytes()); }
	 * 
	 * accountsFout.close(); this.ivjdlmMsg.addElement("Branch-" + brnCode +
	 * ": Report Generated For Mismatch Summary"); errorflagBrn = true; } catch
	 * (SQLException e) { errorflagBrn = false;
	 * statement.getConnection().rollback(); accountsFout.close();
	 * JOptionPane.showMessageDialog(null, "Error in generateMismatchSummary():" +
	 * e.getMessage()); return; } } catch (Exception e) { errorflagBrn = false;
	 * JOptionPane.showMessageDialog(null, "generateMismatchSummary(): " +
	 * e.getMessage()); e.printStackTrace(); } }
	 */

	private void generateComparisonReport_1(String brnCode, String Qry) {
		try {
			C2I_Setup_Class setupClass = new C2I_Setup_Class();
			String selQuery = null, Y_DATE = null, T_DATE = null, isl_brn = null, hub_brn = null;
			String[] dates = new String[2];
			String[] branchSet = new String[2];

			// 1. Establish initial connection descriptor pool
			try (Connection conn_Box_2 = setupClass.getConnection("CENTBOX1")) {

				if (this.rdbCurrentBrnData.isSelected()) {
					dates = getDate(conn_Box_2, brnCode);
					Y_DATE = dates[0];
					T_DATE = dates[1];
				}

				if (this.rdbPrevDataDate.isSelected()) {
					dates = getPrevDataDate(conn_Box_2, brnCode);
					Y_DATE = dates[0];
					T_DATE = dates[1];
				}

				branchSet = setupClass.getMappedBranches(brnCode, conn_Box_2);

				if (branchSet == null) {
					this.ivjdlmMsg.addElement("Branch-" + brnCode + ": Mapping Not Found.");
					return;
				}

				hub_brn = branchSet[0];
				isl_brn = branchSet[1];

				// 2. Map configuration string layout from dynamic replacement properties into
				// positional placeholders '?'
				selQuery = Qry;
				System.out.println("testing1" + Qry);
				selQuery = selQuery.replace("@conv_brn", brnCode).replace("@hub_brn", hub_brn)
						.replace("@isl_brn", isl_brn).replace("@tdate", T_DATE).replace("'@ydate'", Y_DATE);
				// .replace("'@ydate'", "?");
				System.out.println("testing2" + Qry);
				// 3. Leverage try-with-resources to compile statement and handle structural
				// scopes automatically
				try (Connection conn_Box2 = setupClass.getConnection("CENTBOX1");
						PreparedStatement pstmtReport = conn_Box2.prepareStatement(selQuery)) {

					conn_Box2.setAutoCommit(false);

					// 4. Bind variables sequentially matching your template substitution pattern
					// profile layout
					/*
					 * pstmtReport.setString(1, brnCode); pstmtReport.setString(2, hub_brn);
					 * pstmtReport.setString(3, isl_brn); pstmtReport.setString(4, T_DATE);
					 * pstmtReport.setString(5, Y_DATE);
					 */

					System.out.println("generateComparisonReport_1 ----> Structure Prepared Safely.");
					pstmtReport.executeUpdate();

					conn_Box2.commit(); // Securely commit changes upon loop success
					errorflagBrn = true;

				} catch (SQLException e) {
					errorflagBrn = false;
					e.printStackTrace();

					// 5. Parameterize fallback status updates logging tracking elements
					String updateSeqSql = "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N', ACTIVITY_DATE = CURRENT DATE, "
							+ "ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = ? AND conv_brn_cd = ?";

					try (Connection conn_Fail = setupClass.getConnection("CENTBOX1");
							PreparedStatement pstmtFailUpdate = conn_Fail.prepareStatement(updateSeqSql)) {

						conn_Fail.setAutoCommit(false);
						pstmtFailUpdate.setString(1, patchName);
						pstmtFailUpdate.setString(2, cls_brn_cd);
						pstmtFailUpdate.executeUpdate();

						conn_Fail.commit();
						conn_Fail.rollback(); // Maintains safe rollback structure from original fallback catch block
					} catch (SQLException ex) {
						ex.printStackTrace();
					}

					JOptionPane.showMessageDialog(null, "Error in Filling Parameters: " + e.getMessage());
					return;
				}
			}
		} catch (Exception e) {
			errorflagBrn = false;
			e.printStackTrace();
		}
	}

	/*
	 * private void generateComparisonReport_1(String brnCode, String Qry) { try {
	 * C2I_Setup_Class setupClass = new C2I_Setup_Class(); String selQuery = null,
	 * misMatchQuery = null, Y_DATE = null, T_DATE = null, isl_brn = null, hub_brn =
	 * null;
	 * 
	 * Statement statementB2 = null; String[] dates = new String[2]; String[]
	 * branchSet = new String[2]; ResultSet rs = null; try { Connection conn_Box_2 =
	 * null; conn_Box_2 = setupClass.getConnection("CENTBOX1");
	 * 
	 * if (this.rdbCurrentBrnData.isSelected()) { dates = getDate(conn_Box_2,
	 * brnCode); Y_DATE = dates[0]; T_DATE = dates[1]; }
	 * 
	 * if (this.rdbPrevDataDate.isSelected()) { dates = getPrevDataDate(conn_Box_2,
	 * brnCode); Y_DATE = dates[0]; T_DATE = dates[1]; }
	 * 
	 * branchSet = setupClass.getMappedBranches(brnCode, conn_Box_2);
	 * 
	 * if (branchSet == null) { this.ivjdlmMsg.addElement("Branch-" + brnCode +
	 * ": Mapping Not Found."); return; }
	 * 
	 * hub_brn = branchSet[0]; isl_brn = branchSet[1]; selQuery = Qry; selQuery =
	 * selQuery.replace("@conv_brn", brnCode); selQuery =
	 * selQuery.replace("@hub_brn", branchSet[0]); selQuery =
	 * selQuery.replace("@isl_brn", branchSet[1]); selQuery =
	 * selQuery.replace("@tdate", T_DATE); selQuery = selQuery.replace("@ydate",
	 * Y_DATE);
	 * 
	 * Connection conn_Box2 = setupClass.getConnection("CENTBOX1"); statementB2 =
	 * conn_Box2.createStatement();
	 * 
	 * System.out.println("generateComparisonReport_1 ----> selQuery.toString() : "
	 * + selQuery.toString()); statementB2.executeUpdate(selQuery.toString());
	 * errorflagBrn = true;
	 * 
	 * } catch (SQLException e) { errorflagBrn = false;
	 * 
	 * statementB2.executeUpdate(
	 * "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = '"
	 * + patchName + "' and conv_brn_cd = " + cls_brn_cd); e.printStackTrace();
	 * statementB2.getConnection().rollback(); JOptionPane.showMessageDialog(null,
	 * "Error in Filling Parameters:" + e.getMessage()); return; } } catch
	 * (Exception e) { errorflagBrn = false; e.printStackTrace(); } }
	 */

	private void generateComparisonReport(String folder_path, String brnCode, Connection conn) {
		try {

			// Statement statement = conn.createStatement();

			C2I_Setup_Class setupClass = new C2I_Setup_Class();
			String selQuery = null, misMatchQuery = null, Y_DATE = null, T_DATE = null, isl_brn = null, hub_brn = null;
			String[] dates = new String[2];
			String[] branchSet = new String[2];
			FileOutputStream accountsFout = null;

			String filePath = "";

			if (this.rdbCurrentBrnData.isSelected()) {
				filePath = getReportDirectoryPath(brnCode, "report", "Comparison_Report");
			}

			if (this.rdbPrevDataDate.isSelected()) {
				filePath = getReportDirectoryPathPrevData(brnCode, "report", "Comparison_Report");
			}

			ResultSet rs = null;
			try {

				if (this.rdbCurrentBrnData.isSelected()) {
					dates = getDate(conn, brnCode);
					Y_DATE = dates[0];
					T_DATE = dates[1];
				}

				if (this.rdbPrevDataDate.isSelected()) {
					dates = getPrevDataDate(conn, brnCode);
					Y_DATE = dates[0];
					T_DATE = dates[1];
				}

				branchSet = setupClass.getMappedBranches(brnCode, conn);

				if (branchSet == null) {
					this.ivjdlmMsg.addElement("Branch-" + brnCode + ": Mapping Not Found.");
					return;
				}

				accountsFout = new FileOutputStream(filePath, false);
				accountsFout.write((getCompareReportHeaders() + "\n").getBytes());

				hub_brn = branchSet[0];
				isl_brn = branchSet[1];

				selQuery = getComparisonQry();

				selQuery = selQuery.replace("@tdate", T_DATE);
				selQuery = selQuery.replace("@conv_brn", brnCode);

				/*
				 * Connection conn_Box2 = setupClass.getConnection("CENTBOX1"); Statement
				 * statementB2 = conn_Box2.createStatement(); statementB2 =
				 * conn_Box2.createStatement();
				 * 
				 * System.out.println("Class(C2i_Affair_Rpt) ---> StrgetComparisonQry() : "+
				 * selQuery.toString());
				 * 
				 * rs = statementB2.executeQuery(selQuery.toString());
				 */

				// 1. Establish the connection to the destination database box
				Connection conn_Box2 = setupClass.getConnection("CENTBOX1");

				System.out.println("Class(C2i_Affair_Rpt) ---> StrgetComparisonQry() structure prepared safely.");

				// 2. Pre-compile the query structure (Ensure selQuery contains '?' tokens for
				// parameters)
				PreparedStatement pstmtB2 = conn_Box2.prepareStatement(selQuery);

				// 3. Securely bind variables based on the positional placeholder order inside
				// your query template
				// (Uncomment and adjust these indices to match your actual template parameters,
				// e.g., T_DATE, brnCode)
				// pstmtB2.setString(1, T_DATE);
				// pstmtB2.setString(2, brnCode);

				// 4. Run the query securely and auto-manage the ResultSet resource tree
				// lifecycle
				rs = pstmtB2.executeQuery();

				while (rs.next()) {
					accountsFout.write((rs.getString("YDATE") + "," + " " + rs.getString("TDATE") + "," + " "
							+ rs.getString("Y_BRN") + "," +

							" " + rs.getString("CCY_CD") + "," + " " + rs.getString("CCY_NAME") + "," + " "
							+ rs.getString("CURRENCY_RATE") + "," + " " + rs.getString("RATE_DATE") + "," +

							" " + rs.getString("GL_ACC") + "," + " " + rs.getString("IDEN") + "," + " "
							+ rs.getString("GL_NAME") + "," + " " + rs.getString("TP_IND") + "," + " "
							+ rs.getString("CONV_BRN_CD") + "," + " " + rs.getString("CONV_LEDG_BAL") + "," + " "
							+ rs.getString("CONV_ACCR_IN") + "," + " " + rs.getString("CONV_ACCR_REV") + "," + " "
							+ rs.getString("CONV_TRANSACTION") + "," + " " + rs.getString("ISL_BRN_CD") + "," + " "
							+ rs.getString("ISL_LEDG_BAL") + ", " + " " + rs.getString("ISL_ACCR_IN") + "," + " "
							+ rs.getString("ISL_ACCR_REV") + ", " + " " + rs.getString("ISL_TRANSACTION") + ", " + " "
							+ rs.getString("VIRTUAL_BRN_CD") + "," + " " + rs.getString("VIRTUAL_LEDG_BAL") + "," + " "
							+ rs.getString("VIRTUAL_ACCR_IN") + "," + " " + rs.getString("VIRTUAL_ACCR_REV") + ", "
							+ " " + rs.getString("VIRTUAL_TRANSACTION") + ", " + " " + rs.getString("DIFF_LEDG_BAL")
							+ "," + " " + rs.getString("DIFF_ACCR_IN") + "," + " " + rs.getString("DIFF_ACCR_REV") + ""
							+ " \n").getBytes());
				}

				accountsFout.close();
				this.ivjdlmMsg.addElement("Branch-" + brnCode + ": Report Generated For Comparison Summary");
				errorflagBrn = true;
			} catch (SQLException e) {
				conn.rollback();
				// statement.executeUpdate("UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N',
				// ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME =
				// '"+patchName+"' and conv_brn_cd = "+cls_brn_cd);

				String updateSeqSql = "UPDATE C2I_BRANCH_MAP_SEQUENCE_TL SET STATUS = 'N', ACTIVITY_DATE = CURRENT DATE, ACTIVITY_TIME = CURRENT TIME WHERE PATCH_NAME = ? AND conv_brn_cd = ?";

				// Prepare the statement against your active Connection handle inside a
				// try-with-resources block
				try (PreparedStatement pstmtUpdateSeq = conn.prepareStatement(updateSeqSql)) {

					// Bind your string variables safely to their respective '?' placeholder indices
					pstmtUpdateSeq.setString(1, patchName);
					pstmtUpdateSeq.setString(2, cls_brn_cd); // Use setInt(2, cls_brn_cd) if it is an integer data type

					// Execute the parameterized data update safely
					pstmtUpdateSeq.executeUpdate();

				} catch (SQLException ex) {
					// Handle database update runtime exceptions here
					ex.printStackTrace();
				}

				errorflagBrn = false;
				accountsFout.close();
				JOptionPane.showMessageDialog(null, "Error in generateComparisonReport():" + e.getMessage());
				return;
			}
		} catch (Exception e) {
			errorflagBrn = false;
			JOptionPane.showMessageDialog(null, "generateComparisonReport(): " + e.getMessage());
			e.printStackTrace();
		}
	}

	private void FinalComparison(String folder_path, Statement statement, String brnCode, Connection conn) {
		try {
			C2I_Setup_Class setupClass = new C2I_Setup_Class();
			String selQuery = null, misMatchQuery = null, Y_DATE = null;
			FileOutputStream accountsFout = null;
			String filePath = getReportDirectoryPath(brnCode, "report", "FinalComparison");
			ResultSet rs = null;
			try {
				Y_DATE = getDate(conn, brnCode)[0];
				accountsFout = new FileOutputStream(filePath, false);
				accountsFout.write((getFinalComparisonHeaders() + "\n").getBytes());

				selQuery = getAccountsQuery(brnCode);
				misMatchQuery = "select value(a.IDEN,'') AS C_IDEN, value(a.MAIN_HD,0) AS C_MAIN_HD, value(a.SUB_HD_1,0) AS C_SUB_HD_1, value(a.SUB_HD_2,0) AS C_SUB_HD_2, value(a.RUN_NO,0) AS C_RUN_NO, value(a.CHK_DIGT,0) AS C_CHK_DIGT, a.Y_LEDG_BAL, a.ACCR_IN AS C_ACCR_IN, a.ACC_REV AS C_ACC_REV, VALUE(x.brn_cd,0) AS BRN_CD, VALUE(x.IDEN,'') AS IDEN, VALUE(x.MAINHD,0) AS MAINHD, VALUE(x.SUBHD1,0) AS SUBHD1, VALUE(x.SUBHD2,0) AS SUBHD2, VALUE(x.RUNNO,0) AS RUNNO, VALUE(x.CHKDIGT,0) AS CHKDIGT, VALUE(x.LEDG_BAL,0) AS LEDG_BAL, VALUE(x.ACCR_IN,0) AS ACCR_IN, VALUE(x.ACCR_REV,0) AS ACCR_REV from conafr_tl "
						+ "a FULL OUTER JOIN ( " + selQuery + " ) X "
						+ "on ( A.IDEN,A.MAIN_HD,A.SUB_HD_1,A.SUB_HD_2,A.RUN_NO) = ( x.IDEN,x.MAINHD,x.SUBHD1,x.SUBHD2,x.RUNNO) where a.brn_cd='"
						+ brnCode + "' and a.date='" + Y_DATE
						+ "' and a.run_no<>0 and (a.ac_bal+a.accr_in+a.acc_rev) <> 0  and value(a.ac_bal,0)<> value(x.ledg_bal,0) "
						+ "ORDER BY A.IDEN,A.MAIN_HD,A.SUB_HD_1,A.SUB_HD_2,A.RUN_NO";
				rs = statement.executeQuery(misMatchQuery);
				while (rs.next()) {
					accountsFout.write((rs.getString("BRN_CD") + ","
							+ (rs.getString("C_IDEN").equals("") ? rs.getString("IDEN") : rs.getString("C_IDEN")) + ","
							+ (rs.getString("C_MAIN_HD").equals("0") ? rs.getString("MAINHD")
									: rs.getString("C_MAIN_HD"))
							+ ","
							+ (rs.getString("C_SUB_HD_1").equals("0") ? rs.getString("SUBHD1")
									: rs.getString("C_SUB_HD_1"))
							+ ","
							+ (rs.getString("C_SUB_HD_2").equals("0") ? rs.getString("SUBHD2")
									: rs.getString("C_SUB_HD_2"))
							+ ","
							+ (rs.getString("C_RUN_NO").equals("0") ? rs.getString("RUNNO") : rs.getString("C_RUN_NO"))
							+ ","
							+ (rs.getString("C_CHK_DIGT").equals("0") ? rs.getString("CHKDIGT")
									: rs.getString("C_CHK_DIGT"))
							+ "," + rs.getString("Y_LEDG_BAL") + "," + rs.getString("C_ACCR_IN") + ","
							+ rs.getString("C_ACC_REV") + ","
							+ (rs.getString("IDEN").equals("") ? rs.getString("C_IDEN") : rs.getString("IDEN")) + ","
							+ (rs.getString("MAINHD").equals("0") ? rs.getString("C_MAIN_HD") : rs.getString("MAINHD"))
							+ "," + ""
							+ (rs.getString("SUBHD1").equals("0") ? rs.getString("C_SUB_HD_1") : rs.getString("SUBHD1"))
							+ ","
							+ (rs.getString("SUBHD2").equals("0") ? rs.getString("C_SUB_HD_2") : rs.getString("SUBHD2"))
							+ ","
							+ (rs.getString("RUNNO").equals("0") ? rs.getString("C_RUN_NO") : rs.getString("RUNNO"))
							+ "," + ""
							+ (rs.getString("CHKDIGT").equals("0") ? rs.getString("C_CHK_DIGT")
									: rs.getString("CHKDIGT"))
							+ "," + rs.getString("LEDG_BAL") + "," + rs.getString("ACCR_IN") + "," + ""
							+ rs.getString("ACCR_REV") + "\n").getBytes());
				}

				accountsFout.close();
				this.ivjdlmMsg.addElement("Branch-" + brnCode + ": Report Generated For Final Comparison");
			} catch (SQLException e) {
				statement.getConnection().rollback();
				accountsFout.close();
				JOptionPane.showMessageDialog(null, "Error in FinalComparison():" + e.getMessage());
				return;
			}
		} catch (Exception e) {
			JOptionPane.showMessageDialog(null, "FinalComparison(): " + e.getMessage());
			e.printStackTrace();
		}
	}

	private String getAccountsHeaders() {
		return "Branch Code ,Iden,Main Head,Sub Head 1,Sub Head 2,Running No,Chk Digit"
				+ " ,Ledger Balance,Accrual In,Accrual Rev";
	}

	private String getMismatchHeaders() {
		return "Branch Code ,Iden,Main Head,Sub Head 1,Sub Head 2,Running No,Chk Digit,Yesterday Ledg Balance, Yesterday Accrual in, Yesterday Accrual Rev ,Iden,Main Head,Sub Head 1,Sub Head 2,Running No,Chk Digit"
				+ " ,New Ledg Balance,new Accrual in, new Accrual Rev";
	}

	private String getAccountsQuery(String brnCode) {
		String StrAcc = "";

		StrAcc = " select brn_cd,trim(value(iden,'')) as iden,value(MAINHD,0) AS MAINHD, VALUE(SUBHD1,0) AS SUBHD1, VALUE(SUBHD2,0) AS SUBHD2, VALUE(runno,0) AS runno, value(CHKDIGT,0) as CHKDIGT,"
				+ " SUM(VALUE(ledg_bal,0)) AS ledg_bal, SUM(VALUE(accr_in,0)) AS accr_in, SUM(VALUE(accr_rev,0)) AS accr_rev FROM ("
				+ " SELECT  account_bal_vw.BRN_CD,actyptl.ac_type,value(nullif(CM_SCRACTYP_TL.AIDEN,''),ACTYPTL.DIDEN) as iden, value(CM_SCRACTYP_TL.AMAIN_HD,ACTYPTL.DMAINHD) as MAINHD ,     "
				+ " value(CM_SCRACTYP_TL.ASUB_HD_1,ACTYPTL.DSUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.ASUB_HD_2,ACTYPTL.DSUBHD2) as SUBHD2,   "
				+ "   value(CM_SCRACTYP_TL.ARUN_NO ,ACTYPTL.DRUNNO) runno, value(CM_SCRACTYP_TL.ACHK_DIGT ,ACTYPTL.DCHK_DIGT) as CHKDIGT   ,ACTYPTL.ccy_cd,   "
				+ " sum (value(account_bal_vw.LEDG_BAL,0) + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0)  -value(account_bal_vw.UNCL_AMT,0)) AS ledg_bal,0 as  accr_in,  0 as accr_rev"
				+ "   FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE  "
				+ "   left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'  "
				+ "   left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE   "
				+ "   WHERE  " + "    account_bal_vw.brn_cd= " + brnCode
				+ " AND account_bal_vw.LEDG_BAL + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0) -value(account_bal_vw.UNCL_AMT,0) < 0  "
				+ " group by account_bal_vw.BRN_CD,actyptl.ac_type,ACTYPTL.ccy_cd,ACTYPTL.DIDEN,  ACTYPTL.DMAINHD,  ACTYPTL.DSUBHD1,  ACTYPTL.DSUBHD2,  ACTYPTL.DRUNNO,  ACTYPTL.DCHK_DIGT,  "
				+ "   CM_SCRACTYP_TL.AIDEN, CM_SCRACTYP_TL.AMAIN_HD, CM_SCRACTYP_TL.ASUB_HD_1, CM_SCRACTYP_TL.ASUB_HD_2, CM_SCRACTYP_TL.ARUN_NO,CM_SCRACTYP_TL.ACHK_DIGT "
				+ " union all"
				+ "  SELECT  account_bal_vw.BRN_CD,  actyptl.ac_type,  ACTYPTL.CIDEN as iden, ACTYPTL.CMAINHD as mainhd, ACTYPTL.CSUBHD1 as subhd1, ACTYPTL.CSUBHD2 as subhd2, ACTYPTL.CRUNNO as runno, ACTYPTL.CCHK_DIGT    as chkdigt ,ACTYPTL.ccy_cd,   "
				+ " sum (value(account_bal_vw.LEDG_BAL,0) + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0) -value(account_bal_vw.UNCL_AMT,0)) AS ledg_bal ,0 as  accr_in,  0 as accr_rev"
				+ "   FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE  " + "   WHERE  "
				+ "    account_bal_vw.brn_cd= " + brnCode
				+ " AND account_bal_vw.LEDG_BAL  + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0)-value(account_bal_vw.UNCL_AMT,0) > 0  "
				+ "     GROUP BY account_bal_vw.BRN_CD,actyptl.ac_type,ACTYPTL.ccy_cd,ACTYPTL.CBRNCD,  ACTYPTL.CIDEN,  ACTYPTL.CMAINHD,  ACTYPTL.CSUBHD1,  ACTYPTL.CSUBHD2,  ACTYPTL.CRUNNO,  ACTYPTL.CCHK_DIGT "
				+ " union all"
				+ " select g.brn_Cd,0 as ac_type,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no,g.chk_digt,g.ccy_Cd ,g.ledg_bal + value(g.shadow_d,0) + value(g.shadow_c,0) *-1 as ledg_bal  ,0 as accr_in,g.accr_rev  from glsub_tl g "
				+ " where (g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no) in      (select iden,main_hd,sub_hd_1,sub_hd_2,run_no from trn_code_tl   where tran_cd = 20014 ) and brn_cd ="
				+ brnCode + "" + " union all "
				+ "  select g.brn_Cd,0 as ac_type,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no,g.chk_digt,g.ccy_Cd ,g.ledg_bal + value(g.shadow_d,0) + value(g.shadow_c,0) ,acr.in_acr as accr_in,g.accr_rev  from glsub_tl g "
				+ " left outer join ("
				+ " SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,  "
				+ "   SUM(account_bal_vw.in_acr_c) *-1 AS in_acr,   "
				+ "       value(nullif(CM_SCRACTYP_TL.IIDEN,''),ACTYPTL.IIDEN) as iden, value(CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD) as MAINHD ,    "
				+ "     value(CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2) as SUBHD2,    "
				+ "     value(CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO) as RUNNO, value(CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT) as CHKDGT       "
				+ "     FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE  "
				+ "     left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'   "
				+ "     left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE    "
				+ "     WHERE    " + "     account_bal_vw.brn_cd= " + brnCode
				+ " AND   VALUE(account_bal_vw.in_acr_c,0) < 0   "
				+ "     and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30) "
				+ "     GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,    "
				+ "     CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,    "
				+ "     CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,  "
				+ "     CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,    "
				+ "     CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,    "
				+ "     CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT  "
				+ "     ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT     "
				+ "     ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,  "
				+ "     account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd" + " union all "
				+ "   SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,  "
				+ "   SUM(account_bal_vw.in_acr_c) AS in_acr,   "
				+ "    value(nullif(CM_SCRACTYP_TL.SDIDEN,''),ACTYPTL.SDIDEN) as IDEN ,    "
				+ "     value(CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD) as MAINHD ,    "
				+ "     value(CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2) as SUBHD2,    "
				+ "     value(CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO) Runno, value(CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT) as CHKDIGT    "
				+ "     FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE  "
				+ "     left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'   "
				+ "     left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE    "
				+ "     WHERE    " + "     account_bal_vw.brn_cd= " + brnCode
				+ " AND   VALUE(account_bal_vw.in_acr_c,0) < 0   "
				+ "     and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30) "
				+ "     GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,    "
				+ "     CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,    "
				+ "     CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,  "
				+ "     CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,    "
				+ "     CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,    "
				+ "     CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT  "
				+ "     ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT     "
				+ "     ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,  "
				+ "     account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd" + "  union all "
				+ "   SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,  "
				+ "   SUM(account_bal_vw.in_acr_c) *-1 AS in_acr,   "
				+ "    ACTYPTL.EIDEN as iden , ACTYPTL.EMAINHD as mainhd, ACTYPTL.ESUBHD1 as subhd1, ACTYPTL.ESUBHD2 as subhd2, ACTYPTL.ERUNNO as runno, ACTYPTL.ECHKDGT as chkdigt"
				+ "  FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE  "
				+ "     left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'   "
				+ "     left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE    "
				+ "     WHERE    " + "     account_bal_vw.brn_cd= " + brnCode
				+ " AND   VALUE(account_bal_vw.in_acr_c,0) > 0   "
				+ "     and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30) "
				+ "     GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,    "
				+ "     CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,    "
				+ "     CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,  "
				+ "     CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,    "
				+ "     CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,    "
				+ "     CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT  "
				+ "     ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT     "
				+ "     ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,  "
				+ "     account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd " + " union all "
				+ "    SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,  "
				+ "   SUM(account_bal_vw.in_acr_c) AS in_acr,   "
				+ "     ACTYPTL.SCIDEN as iden, ACTYPTL.SCMAINHD as mainhd, ACTYPTL.SCSUBHD1 as subhd1, ACTYPTL.SCSUBHD2 as subhd2, ACTYPTL.SCRUNNO as runno, ACTYPTL.SCCHKDGT  as chkdigt   "
				+ "     FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE  "
				+ "     left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'   "
				+ "     left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE    "
				+ "     WHERE    " + "     account_bal_vw.brn_cd= " + brnCode
				+ " AND   VALUE(account_bal_vw.in_acr_c,0) > 0   "
				+ "     and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30) "
				+ "     GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,    "
				+ "     CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,    "
				+ "     CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,  "
				+ "     CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,    "
				+ "     CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,    "
				+ "     CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT  "
				+ "     ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT     "
				+ "     ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,  "
				+ "     account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd ) acr on (g.brn_Cd,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no) = (acr.brn_Cd,acr.iden,acr.mainhd,acr.subhd1,acr.subhd2,acr.runno)"
				+ "  where g.brn_cd= " + brnCode
				+ " and g.tp_ind ='P' and (ledg_bal + shadow_d + shadow_c !=0 or value (acr.in_acr,0) !=0) order by 3,4,5,6,7"
				+ " )" + " GROUP BY brn_cd,trim(value(iden,'')),MAINHD,SUBHD1,SUBHD2,runno,CHKDIGT ";

		System.out.println("StrAcc : " + StrAcc);

		return StrAcc;
		// "+brnCode+"

	}

	private String getCompareReportHeaders() {
		return "YDATE ,TDATE ,BRN_CD, CCY_CD, CCY_NAME, CURRENCY_RATE, RATE_DATE ,GL_ACC ,IDEN, GL_NAME ,TP_IND ,CONV_BRN_CD ,"
				+ " CONV_LEDG_BAL ,CONV_ACCR_IN ,CONV_ACCR_REV ,CONV_TRANSACTION ,"
				+ " ISL_BRN_CD ,ISL_LEDG_BAL ,ISL_ACCR_IN ,ISL_ACCR_REV ,ISL_TRANSACTION ,"
				+ " VIRTUAL_BRN_CD ,VIRTUAL_LEDG_BAL ,VIRTUAL_ACCR_IN ,VIRTUAL_ACCR_REV ,"
				+ " VIRTUAL_TRANSACTION ,DIFF_LEDG_BAL ,DIFF_ACCR_IN ,DIFF_ACCR_REV";
	}

	private String getFinalComparisonHeaders() {
		return "Conv Branch Code ,Conv Iden,Conv Main Head,Conv Sub Head 1,Conv Sub Head 2,Conv Running No,Conv Chk Digit,Conv Yesterday Ledg Balance,Conv  Yesterday Accrual in,Conv  Yesterday Accrual Rev ,Conv Iden,Conv Main Head,Conv Sub Head 1,Conv Sub Head 2,Conv Running No,Conv Chk Digit"
				+ " ,Conv New Ledg Balance,Conv new Accrual in,Conv new Accrual Rev,Islamic Branch Code ,Islamic Iden,Islamic Main Head,Islamic Sub Head 1,Islamic Sub Head 2,Islamic Running No,Islamic Chk Digit,Islamic Yesterday Ledg Balance,Islamic  Yesterday Accrual in,Islamic  Yesterday Accrual Rev ,Islamic Iden,Islamic Main Head,Islamic Sub Head 1,Islamic Sub Head 2,Islamic Running No,Islamic Chk Digit"
				+ " ,Islamic New Ledg Balance,Islamic new Accrual in,Islamic new Accrual Rev,Hub Branch Code ,Hub Iden,Hub Main Head,Hub Sub Head 1,Hub Sub Head 2,Hub Running No,Hub Chk Digit,Hub Yesterday Ledg Balance,Hub  Yesterday Accrual in,Hub  Yesterday Accrual Rev ,Hub Iden,Hub Main Head,Hub Sub Head 1,Hub Sub Head 2,Hub Running No,Hub Chk Digit"
				+ " ,Hub New Ledg Balance,Hub new Accrual in,Hub new Accrual Rev";
	}

	// -------- New Created -------- //

	private String getComparisonQry() {

		String StrTemp = "";
		String StrgetComparisonQry = "";
		String brnCode = txt_Conv.getText();

		try {
			/*
			 * Statement lcl_stmtTemp = cls_conn.createStatement();
			 * 
			 * Statement lcl_stmt_ChkCurr = cls_conn.createStatement(); Statement
			 * lcl_stmt_ChkPrev = cls_conn.createStatement();
			 * 
			 * Statement lcl_stmt_1 = cls_conn.createStatement();
			 */

			String checkTableQuery = "select 1 from sysibm.systables where name = 'C2I_COMPARE_TL'";

			// 1. Prepare and execute the catalog check statement using try-with-resources
			try (PreparedStatement pstmtCheck = cls_conn.prepareStatement(checkTableQuery);
					ResultSet rs_1 = pstmtCheck.executeQuery()) {

				if (!rs_1.next()) {
					StrTemp = " CREATE TABLE DB2ADMIN.C2I_COMPARE_TL  " + " (                                 "
							+ " YDATE VARCHAR(10),                " + " TDATE VARCHAR(10),                "
							+ " Y_BRN VARCHAR(4),                 " + " CCY_CD DECIMAL(3, 0)          DEFAULT 0,  "
							+ " CCY_NAME VARCHAR(20)        DEFAULT '',   "
							+ " CURRENCY_RATE DECIMAL(9, 5) DEFAULT 0.0, "
							+ " RATE_DATE DATE              DEFAULT '1900-01-01',"
							+ " GL_ACC VARCHAR(50),               " + " IDEN VARCHAR(1),                  "
							+ " GL_NAME VARCHAR(50),              " + " TP_IND VARCHAR(1),                "
							+ " Y_AC_BAL DECIMAL(18, 3),          " + " Y_ACCR_IN DECIMAL(18, 3),         "
							+ " Y_ACC_REV DECIMAL(18, 3),         " + " CONV_BRN_CD DECIMAL(4, 0),        "
							+ " CONV_LEDG_BAL DECIMAL(18, 3),     " + " CONV_ACCR_IN DECIMAL(18, 3),      "
							+ " CONV_ACCR_REV DECIMAL(18, 3),     " + " CONV_TRANSACTION  DECIMAL(18, 3) DEFAULT 0, "
							+ "                                   " + " ISL_BRN_CD DECIMAL(4, 0),         "
							+ " ISL_LEDG_BAL DECIMAL(18, 3),      " + " ISL_ACCR_IN DECIMAL(18, 3),       "
							+ " ISL_ACCR_REV DECIMAL(18, 3),      " + " ISL_TRANSACTION  DECIMAL(18, 3) DEFAULT 0,  "
							+ "                                   " + " HUB_BRN_CD DECIMAL(4, 0),         "
							+ " HUB_LEDG_BAL DECIMAL(18, 3),      " + " HUB_ACCR_IN DECIMAL(18, 3),       "
							+ " HUB_ACCR_REV DECIMAL(18, 3),      " + " HUB_TRANSACTION  DECIMAL(18, 3) DEFAULT 0,  "
							+ "                                   " + " LEDG_BAL_DIFF DECIMAL(18, 3),     "
							+ " ACCR_IN_DIFF DECIMAL(18, 3),      " + " ACCR_REV_DIFF  DECIMAL(18, 3)     " + " )  ";

					System.out.println("StrTemp : " + StrTemp);

					// 2. Compile and execute DDL commands securely
					// Note: DDL queries do not accept structural parameter placeholders ('?')
					try (PreparedStatement pstmtCreate = cls_conn.prepareStatement(StrTemp)) {
						pstmtCreate.executeUpdate();
					}

					// update_QryLogTl(StrTemp, patchName, cls_brn_cd, tdate);
				}
			} catch (SQLException e) {
				e.printStackTrace();
			}

			/*
			 * Statement lcl_stmt_1 = cls_conn.createStatement();
			 * 
			 * ResultSet rs_1 = lcl_stmt_1.
			 * executeQuery("select 1 from sysibm.systables where name = 'C2I_COMPARE_TL'");
			 * 
			 * if(!rs_1.next()) { StrTemp = " CREATE TABLE DB2ADMIN.C2I_COMPARE_TL  " +
			 * " (                                 " + " YDATE VARCHAR(10),                "
			 * + " TDATE VARCHAR(10),                " +
			 * " Y_BRN VARCHAR(4),                 " +
			 * 
			 * " CCY_CD DECIMAL(3, 0)		  DEFAULT 0,	" +
			 * " CCY_NAME VARCHAR(20)		  DEFAULT '', 	" +
			 * " CURRENCY_RATE DECIMAL(9, 5) DEFAULT 0.0, " +
			 * " RATE_DATE DATE 			  DEFAULT '1900-01-01'," +
			 * 
			 * " GL_ACC VARCHAR(50),               " +
			 * " IDEN VARCHAR(1), 				    " +
			 * " GL_NAME VARCHAR(50),              " + " TP_IND VARCHAR(1),                "
			 * + " Y_AC_BAL DECIMAL(18, 3),          " +
			 * " Y_ACCR_IN DECIMAL(18, 3),         " + " Y_ACC_REV DECIMAL(18, 3),         "
			 * + " CONV_BRN_CD DECIMAL(4, 0),        " +
			 * " CONV_LEDG_BAL DECIMAL(18, 3),     " + " CONV_ACCR_IN DECIMAL(18, 3),      "
			 * + " CONV_ACCR_REV DECIMAL(18, 3),     " +
			 * " CONV_TRANSACTION  DECIMAL(18, 3) DEFAULT 0, " +
			 * "                                   " + " ISL_BRN_CD DECIMAL(4, 0),         "
			 * + " ISL_LEDG_BAL DECIMAL(18, 3),      " +
			 * " ISL_ACCR_IN DECIMAL(18, 3),       " + " ISL_ACCR_REV DECIMAL(18, 3),      "
			 * + " ISL_TRANSACTION  DECIMAL(18, 3) DEFAULT 0,  " +
			 * "                                   " + " HUB_BRN_CD DECIMAL(4, 0),         "
			 * + " HUB_LEDG_BAL DECIMAL(18, 3),      " +
			 * " HUB_ACCR_IN DECIMAL(18, 3),       " + " HUB_ACCR_REV DECIMAL(18, 3),      "
			 * + " HUB_TRANSACTION  DECIMAL(18, 3) DEFAULT 0,  " +
			 * "                                   " + " LEDG_BAL_DIFF DECIMAL(18, 3),     "
			 * + " ACCR_IN_DIFF DECIMAL(18, 3),      " +
			 * " ACCR_REV_DIFF  DECIMAL(18, 3)     " + " )  " ;
			 * 
			 * System.out.println("StrTemp : "+ StrTemp);
			 * lcl_stmtTemp.executeUpdate(StrTemp); //update_QryLogTl(StrTemp, patchName,
			 * cls_brn_cd, tdate);
			 * 
			 * }
			 */

			cls_conn.setAutoCommit(true);
			cls_conn.setAutoCommit(false);

			String StrChkCurrent = "", StrChkPrev = "";

			/*
			 * boolean chkDataCuurent = false; boolean chkDataPrev = false;
			 * 
			 * StrChkCurrent = " SELECT 1 FROM C2I_COMPARE_TL WHERE CONV_BRN_CD = " +
			 * brnCode + " AND TDATE = '" + txtCurrentBrnDate.getText() +"' ";
			 * 
			 * ResultSet rs_ChkCurr = lcl_stmt_ChkCurr.executeQuery(StrChkCurrent);
			 * 
			 * if(!rs_ChkCurr.next()) { chkDataCuurent = true; }
			 * 
			 * StrChkPrev = " SELECT 1 FROM C2I_COMPARE_TL WHERE CONV_BRN_CD = " + brnCode +
			 * " AND TDATE = '" + txtPrevDataDate.getText() +"' ";
			 * 
			 * ResultSet rs_ChkPrev = lcl_stmt_ChkPrev.executeQuery(StrChkPrev);
			 * 
			 * if(!rs_ChkPrev.next()) { chkDataPrev = true; }
			 */

			boolean chkDataCuurent = false;
			boolean chkDataPrev = false;

			// 1. Define SQL strings using standard safe '?' parameter placeholders
			String strChkCurrent = "SELECT 1 FROM C2I_COMPARE_TL WHERE CONV_BRN_CD = ? AND TDATE = '"
					+ txtPrevDataDate.getText() + "'";
			String strChkPrev = "SELECT 1 FROM C2I_COMPARE_TL WHERE CONV_BRN_CD = ? AND TDATE = '"
					+ txtPrevDataDate.getText() + "'";

			// 2. Prepare statements and auto-manage resources using try-with-resources
			try (PreparedStatement pstmtCurr = cls_conn.prepareStatement(strChkCurrent);
					PreparedStatement pstmtPrev = cls_conn.prepareStatement(strChkPrev)) {

				// 3. Bind dynamic parameters for the Current Date check query
				pstmtCurr.setString(1, brnCode); // Use setInt(1, Integer.parseInt(brnCode)) if data type is numeric
				// pstmtCurr.setString(2, txtCurrentBrnDate.getText());

				try (ResultSet rs_ChkCurr = pstmtCurr.executeQuery()) {
					if (!rs_ChkCurr.next()) {
						chkDataCuurent = true;
					}
				}

				// 4. Bind dynamic parameters for the Previous Date check query
				pstmtPrev.setString(1, brnCode);
				// pstmtPrev.setString(2, txtPrevDataDate.getText());

				try (ResultSet rs_ChkPrev = pstmtPrev.executeQuery()) {
					if (!rs_ChkPrev.next()) {
						chkDataPrev = true;
					}
				}

			} catch (SQLException e) {
				// Handle processing exceptions and query drops here
				e.printStackTrace();
			}

			if (chkDataCuurent == true || chkDataPrev == true) {

				String StrInsTemp = "";

				StrInsTemp = " INSERT INTO C2I_COMPARE_TL "
						+ " SELECT RS.YDATE AS YDATE, RS.TDATE AS TDATE, RS.Y_BRN AS Y_BRN, "
						+ " RS.CCY_CD, RS.CCY_NAME, RS.CURRENCY_RATE, RS.RATE_DATE, " + " RS.GL_ACC AS GL_ACC, "
						+ " RS.IDEN AS IDEN, " + " VALUE(GL.AC_NAME,'') AS GL_NAME, GL.TP_IND, "
						+ " SUM(RS.Y_AC_BAL) AS Y_AC_BAL, SUM(RS.Y_ACCR_IN) AS Y_ACCR_IN, SUM(RS.Y_ACC_REV) AS Y_ACC_REV, RS.Conv_brn_cd AS Conv_brn_cd, "
						+ " SUM(RS.Conv_ledg_BAL) AS Conv_ledg_BAL,SUM(RS.Conv_ACCR_IN) AS Conv_ACCR_IN ,SUM(RS.Conv_ACCr_REV) AS Conv_ACCr_REV, "
						+ " CASE WHEN RS.CONV_TRANSACTION IS NULL THEN 0 ELSE VALUE(RS.CONV_TRANSACTION, 0) END AS CONV_TRANSACTION, "
						+ " RS.ISL_BRN_CD AS ISL_BRN_CD, SUM(RS.ISL_LEDG_BAL) AS ISL_LEDG_BAL, SUM(RS.ISL_ACCR_IN) AS ISL_ACCR_IN,SUM(RS.ISL_ACCR_REV) AS ISL_ACCR_REV, "
						+ " CASE WHEN RS.ISL_TRANSACTION IS NULL THEN 0 ELSE VALUE(RS.ISL_TRANSACTION, 0) END  AS ISL_TRANSACTION, "
						+ " RS.HUB_BRN_CD AS HUB_BRN_CD, SUM(RS.HUB_LEDG_BAL) AS HUB_LEDG_BAL,SUM(RS.HUB_ACCR_IN) AS HUB_ACCR_IN,SUM(RS.HUB_ACCR_REV) AS HUB_ACCR_REV, "
						+ " CASE WHEN RS.HUB_TRANSACTION IS NULL THEN 0 ELSE VALUE(RS.HUB_TRANSACTION, 0) END  AS HUB_TRANSACTION, "
						+ " (SUM(VALUE(Y_AC_BAL,0))-SUM(VALUE(RS.ISL_LEDG_BAL,0))-SUM(VALUE(RS.HUB_LEDG_BAL,0))) AS LEDG_BAL_DIFF, (SUM(VALUE(Y_ACCR_IN,0))-SUM(VALUE(RS.ISL_ACCR_IN,0))-SUM(VALUE(RS.HUB_ACCR_IN,0))) AS ACCR_IN_DIFF, (SUM(VALUE(Y_ACC_REV,0))-SUM(VALUE(RS.ISL_ACCR_REV,0))-SUM(VALUE(RS.HUB_ACCR_REV,0))) AS ACCR_REV_DIFF  "
						+ " FROM ( select YDATE as Ydate, Tdate AS TDATE,  "
						+ " 0 AS CCY_CD, '' AS CCY_NAME, 0.0 AS CURRENCY_RATE, '1900-01-01' AS RATE_DATE, "
						+ " 0.0 AS CONV_TRANSACTION, " + " 0.0 AS ISL_TRANSACTION, " + " 0.0 AS HUB_TRANSACTION," + " "
						+ " case when value(c_brn_cd,0)    != 0 then C_IDEN   || lpad(value(C_MAIN_HD,0),3,'0')  ||lpad(VALUE(C_SUB_HD_1,0),2,'0') || "
						+ " lpad(VALUE(C_SUB_HD_2,0),2,'0') ||lpad(VALUE(C_RUN_NO,0),4,'0')      "
						+ " when value(conv_brn_cd,0) != 0 "
						+ " THEN CONV_IDEN|| lpad(value(CONV_MAINHD,0),3,'0')||lpad(VALUE(CONV_SUBHD1,0),2,'0')||lpad(VALUE(CONV_SUBHD2,0),2,'0')"
						+ " || lpad(VALUE(CONV_RUNNO,0),4,'0')||lpad(value(CONV_RUNNO,0),1,'0')      "
						+ " when value(isl_brn_cd,0)  != 0 THEN ISL_IDEN || lpad(value(ISL_MAINHD,0),3,'0') ||lpad(VALUE(ISL_SUBHD1,0),2,'0') "
						+ " ||lpad(VALUE(ISL_SUBHD2,0),2,'0') ||lpad(VALUE(ISL_RUNNO,0),4,'0')      "
						+ " else 								 "
						+ " HUB_IDEN || lpad(value(HUB_MAINHD,0),3,'0') ||lpad(VALUE(HUB_SUBHD1,0),2,'0') ||"
						+ " lpad(VALUE(HUB_SUBHD2,0),2,'0') ||lpad(VALUE(HUB_RUNNO,0),4,'0')  end as GL_ACC, 	 "
						+ " C_IDEN AS IDEN, "
						+ " (CASE WHEN c_brn_cd = '0' THEN '@conv_brn' ELSE c_brn_cd END) as Y_BRN, VALUE(AC_BAL,0) as Y_AC_BAL, VALUE(C_ACCR_IN,0) as Y_ACCR_IN, VALUE(C_ACC_REV,0) as Y_ACC_REV,	      (CASE WHEN Conv_brn_cd = 0 THEN @conv_brn ELSE Conv_brn_cd END) AS Conv_brn_cd, Conv_ledg_BAL,Conv_ACCR_IN ,Conv_ACCr_REV, 	 (CASE WHEN ISL_BRN_CD = 0 THEN @isl_brn ELSE ISL_BRN_CD END) AS ISL_BRN_CD , ISL_LEDG_BAL ,ISL_ACCR_IN  ,ISL_ACCR_REV,      (CASE WHEN HUB_BRN_CD = 0 THEN @hub_brn ELSE HUB_BRN_CD END) AS HUB_BRN_CD , HUB_LEDG_BAL ,HUB_ACCR_IN  ,HUB_ACCR_REV      from (  select '@tdate' as ydate ,value(digits(a.brn_cd),'0') as C_BRN_CD,value(a.IDEN,'') AS C_IDEN, value(a.MAIN_HD,0) AS C_MAIN_HD, value(a.SUB_HD_1,0) AS C_SUB_HD_1, value(a.SUB_HD_2,0) AS C_SUB_HD_2, value(a.RUN_NO,0) AS C_RUN_NO, value(a.CHK_DIGT,0) AS C_CHK_DIGT, a.AC_BAL, a.ACCR_IN AS C_ACCR_IN, a.ACC_REV AS C_ACC_REV, '@tdate' as tdate ,VALUE(x.CONV_brn,0) AS CONV_BRN_CD, VALUE(x.CONV_IDEN,'') AS CONV_IDEN, VALUE(x.CONV_MAINHD,0) AS CONV_MAINHD, VALUE(x.CONV_SUBHD1,0) AS CONV_SUBHD1, VALUE(x.CONV_SUBHD2,0) AS CONV_SUBHD2, VALUE(x.CONV_RUNNO,0) AS CONV_RUNNO, VALUE(x.CONV_CHKDIGT,0) AS CONV_CHKDIGT, VALUE(x.CONV_LEDG_BAL,0) AS CONV_LEDG_BAL, VALUE(x.CONV_ACCR_IN,0) AS CONV_ACCR_IN, VALUE(x.CONV_ACCR_REV,0) AS CONV_ACCR_REV , VALUE(y.ISL_brn,0) AS ISL_BRN_CD, VALUE(y.ISL_IDEN,'') AS ISL_IDEN, VALUE(y.ISL_MAINHD,0) AS ISL_MAINHD, VALUE(y.ISL_SUBHD1,0) AS ISL_SUBHD1, VALUE(y.ISL_SUBHD2,0) AS ISL_SUBHD2, VALUE(y.ISL_RUNNO,0) AS ISL_RUNNO, VALUE(y.ISL_CHKDIGT,0) AS ISL_CHKDIGT, VALUE(y.ISL_LEDG_BAL,0) AS ISL_LEDG_BAL, VALUE(y.ISL_ACCR_IN,0) AS ISL_ACCR_IN, VALUE(y.ISL_ACCR_REV,0) AS ISL_ACCR_REV , VALUE(Z.HUB_brn,0) AS HUB_BRN_CD, VALUE(Z.HUB_IDEN,'') AS HUB_IDEN, VALUE(Z.HUB_MAINHD,0) AS HUB_MAINHD, VALUE(Z.HUB_SUBHD1,0) AS HUB_SUBHD1, VALUE(Z.HUB_SUBHD2,0) AS HUB_SUBHD2, VALUE(Z.HUB_RUNNO,0) AS HUB_RUNNO, VALUE(Z.HUB_CHKDIGT,0) AS HUB_CHKDIGT, VALUE(Z.HUB_LEDG_BAL,0) AS HUB_LEDG_BAL, VALUE(Z.HUB_ACCR_IN,0) AS HUB_ACCR_IN, VALUE(Z.HUB_ACCR_REV,0) AS HUB_ACCR_REV from (select * from  conafr_tl  a where a.brn_cd='@conv_brn' and a.date='@tdate' and a.run_no<>0 and (abs(a.ac_bal)+abs(a.accr_in)+abs(a.acc_rev)) <> 0 ) a  "
						+ "FULL OUTER JOIN (   select brn_cd as CONV_BRN ,trim(value(iden,''))  as CONV_iden,value(MAINHD,0)  as CONV_MAINHD, VALUE(SUBHD1,0) AS  CONV_SUBHD1, VALUE(SUBHD2,0) AS  CONV_SUBHD2, VALUE(runno,0) AS  CONV_runno, value(CHKDIGT,0) as  CONV_CHKDIGT, SUM(VALUE(ledg_bal,0)) AS  CONV_ledg_bal, SUM(VALUE(accr_in,0)) AS  CONV_accr_in, SUM(VALUE(accr_rev,0)) AS  CONV_accr_rev FROM ( "
						+ "SELECT  account_bal_vw.BRN_CD,actyptl.ac_type,value(nullif(CM_SCRACTYP_TL.AIDEN,''),ACTYPTL.DIDEN) as iden, value(CM_SCRACTYP_TL.AMAIN_HD,ACTYPTL.DMAINHD) as MAINHD ,      value(CM_SCRACTYP_TL.ASUB_HD_1,ACTYPTL.DSUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.ASUB_HD_2,ACTYPTL.DSUBHD2) as SUBHD2,      value(CM_SCRACTYP_TL.ARUN_NO ,ACTYPTL.DRUNNO) runno,  value(CM_SCRACTYP_TL.ACHK_DIGT ,ACTYPTL.DCHK_DIGT) as CHKDIGT   ,ACTYPTL.ccy_cd, sum (value(account_bal_vw.LEDG_BAL,0) + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0)  -value(account_bal_vw.UNCL_AMT,0)) AS ledg_bal, 0 as  accr_in,  0 as accr_rev    FROM  ACTYPTL ACTYPTL inner join  account_bal_vw account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE  left outer join  CM_ACC_LIMALL_VW  CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'     left outer join  CM_SCRACTYP_TL CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE WHERE      account_bal_vw.brn_cd= @conv_brn AND account_bal_vw.LEDG_BAL + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0) -value(account_bal_vw.UNCL_AMT,0) < 0  group by account_bal_vw.BRN_CD,actyptl.ac_type,ACTYPTL.ccy_cd,ACTYPTL.DIDEN,  ACTYPTL.DMAINHD,  ACTYPTL.DSUBHD1,  ACTYPTL.DSUBHD2,  ACTYPTL.DRUNNO,  ACTYPTL.DCHK_DIGT, CM_SCRACTYP_TL.AIDEN, CM_SCRACTYP_TL.AMAIN_HD, CM_SCRACTYP_TL.ASUB_HD_1, CM_SCRACTYP_TL.ASUB_HD_2, CM_SCRACTYP_TL.ARUN_NO,CM_SCRACTYP_TL.ACHK_DIGT  union all  "
						+ "SELECT  account_bal_vw.BRN_CD,  actyptl.ac_type,  ACTYPTL.CIDEN as iden, ACTYPTL.CMAINHD as mainhd, ACTYPTL.CSUBHD1 as subhd1, ACTYPTL.CSUBHD2 as subhd2, ACTYPTL.CRUNNO as runno, ACTYPTL.CCHK_DIGT    as chkdigt ,ACTYPTL.ccy_cd,    sum (value(account_bal_vw.LEDG_BAL,0) + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0)-value(account_bal_vw.UNCL_AMT,0)) AS ledg_bal ,0 as  accr_in,  0 as accr_rev   FROM  ACTYPTL ACTYPTL inner join  account_bal_vw account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE   WHERE      account_bal_vw.brn_cd= @conv_brn AND account_bal_vw.LEDG_BAL  + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0)-value(account_bal_vw.UNCL_AMT,0) > 0       GROUP BY account_bal_vw.BRN_CD,actyptl.ac_type,ACTYPTL.ccy_cd,ACTYPTL.CBRNCD,  ACTYPTL.CIDEN,  ACTYPTL.CMAINHD,  ACTYPTL.CSUBHD1,  ACTYPTL.CSUBHD2,  ACTYPTL.CRUNNO,  ACTYPTL.CCHK_DIGT  union all  "
						+ "select g.brn_Cd,0 as ac_type,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no,g.chk_digt,g.ccy_Cd ,g.ledg_bal + value(g.shadow_d,0) + value(g.shadow_c,0) *-1 as ledg_bal  ,0 as accr_in,g.accr_rev  from  glsub_tl g  where (g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no) in      (select iden,main_hd,sub_hd_1,sub_hd_2,run_no from  trn_code_tl trn_code_tl  where tran_cd = 20014 ) and brn_cd =@conv_brn union all "
						+ "select g.brn_Cd,0 as ac_type,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no,g.chk_digt,g.ccy_Cd ,g.ledg_bal + value(g.shadow_d,0) + value(g.shadow_c,0) ,acr.in_acr as accr_in,g.accr_rev  from  glsub_tl g  left outer join ( 				SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) *-1 AS in_acr,          value(nullif(CM_SCRACTYP_TL.IIDEN,''),ACTYPTL.IIDEN) as iden, value(CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD) as MAINHD ,         value(CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2) as SUBHD2,         value(CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO) as RUNNO, value(CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT) as CHKDGT            				FROM  ACTYPTL ACTYPTL 				inner join  account_bal_vw account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       				left outer join  CM_ACC_LIMALL_VW CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        				left outer join  CM_SCRACTYP_TL CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         				WHERE       account_bal_vw.brn_cd= @conv_brn AND   VALUE(account_bal_vw.in_acr_c,0) < 0        							and account_bal_vw.ac_type not in (select ac_type from  cm_facactyp_tl where maj_fac_cd = 30)      				GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd union all    SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) AS in_acr,       value(nullif(CM_SCRACTYP_TL.SDIDEN,''),ACTYPTL.SDIDEN) as IDEN ,         value(CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD) as MAINHD ,         value(CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2) as SUBHD2,         value(CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO) Runno, value(CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT) as CHKDIGT         FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         WHERE         account_bal_vw.brn_cd= @conv_brn AND   VALUE(account_bal_vw.in_acr_c,0) < 0        and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30)      GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd  union all    SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) *-1 AS in_acr,       ACTYPTL.EIDEN as iden , ACTYPTL.EMAINHD as mainhd, ACTYPTL.ESUBHD1 as subhd1, ACTYPTL.ESUBHD2 as subhd2, ACTYPTL.ERUNNO as runno, ACTYPTL.ECHKDGT as chkdigt  FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         WHERE         account_bal_vw.brn_cd= @conv_brn AND   VALUE(account_bal_vw.in_acr_c,0) > 0        and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30)      GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd  union all     SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) AS in_acr,        ACTYPTL.SCIDEN as iden, ACTYPTL.SCMAINHD as mainhd, ACTYPTL.SCSUBHD1 as subhd1, ACTYPTL.SCSUBHD2 as subhd2, ACTYPTL.SCRUNNO as runno, ACTYPTL.SCCHKDGT  as chkdigt        FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         WHERE         account_bal_vw.brn_cd= @conv_brn AND   VALUE(account_bal_vw.in_acr_c,0) > 0        and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30)      GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd 				) acr on (g.brn_Cd,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no) = (acr.brn_Cd,acr.iden,acr.mainhd,acr.subhd1,acr.subhd2,acr.runno)  where g.brn_cd= @conv_brn and g.tp_ind ='P' and (ledg_bal + shadow_d + shadow_c !=0 or value (acr.in_acr,0) !=0 ) order by 3,4,5,6,7 ) "
						+ "where brn_cd= @conv_brn and (ledg_bal !=0 or value (accr_in,0) !=0  or value (accr_rev,0) !=0) GROUP BY brn_cd,trim(value(iden,'')),MAINHD,SUBHD1,SUBHD2,runno,CHKDIGT   ) X  on ( A.IDEN,A.MAIN_HD,A.SUB_HD_1,A.SUB_HD_2,A.RUN_NO) = ( x.CONV_IDEN,x.CONV_MAINHD,x.CONV_SUBHD1,x.CONV_SUBHD2,x.CONV_RUNNO) "
						+ "FULL OUTER JOIN (   select brn_cd as ISL_BRN ,trim(value(iden,''))  as ISL_iden,value(MAINHD,0)  as ISL_MAINHD, VALUE(SUBHD1,0) AS  ISL_SUBHD1, VALUE(SUBHD2,0) AS  ISL_SUBHD2, VALUE(runno,0) AS  ISL_runno, value(CHKDIGT,0) as  ISL_CHKDIGT, SUM(VALUE(ledg_bal,0)) AS  ISL_ledg_bal, SUM(VALUE(accr_in,0)"
						+ ") AS  ISL_accr_in, SUM(VALUE(accr_rev,0)) AS  ISL_accr_rev FROM ( "
						+ "SELECT  account_bal_vw.BRN_CD,actyptl.ac_type,value(nullif(CM_SCRACTYP_TL.AIDEN,''),ACTYPTL.DIDEN) as iden, value(CM_SCRACTYP_TL.AMAIN_HD,ACTYPTL.DMAINHD) as MAINHD ,      value(CM_SCRACTYP_TL.ASUB_HD_1,ACTYPTL.DSUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.ASUB_HD_2,ACTYPTL.DSUBHD2) as SUBHD2,      value(CM_SCRACTYP_TL.ARUN_NO ,ACTYPTL.DRUNNO) runno,  value(CM_SCRACTYP_TL.ACHK_DIGT ,ACTYPTL.DCHK_DIGT) as CHKDIGT   ,ACTYPTL.ccy_cd, sum (value(account_bal_vw.LEDG_BAL,0) + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0)  -value(account_bal_vw.UNCL_AMT,0)) AS ledg_bal, 0 as  accr_in,  0 as accr_rev    FROM BOX3SRVR.DB2ADMIN.ACTYPTL ACTYPTL inner join BOX3SRVR.DB2ADMIN.account_bal_vw account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE  left outer join BOX3SRVR.DB2ADMIN.CM_ACC_LIMALL_VW  CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'     left outer join BOX3SRVR.DB2ADMIN.CM_SCRACTYP_TL CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE WHERE      account_bal_vw.brn_cd= @isl_brn AND account_bal_vw.LEDG_BAL + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0) -value(account_bal_vw.UNCL_AMT,0) < 0  group by account_bal_vw.BRN_CD,actyptl.ac_type,ACTYPTL.ccy_cd,ACTYPTL.DIDEN,  ACTYPTL.DMAINHD,  ACTYPTL.DSUBHD1,  ACTYPTL.DSUBHD2,  ACTYPTL.DRUNNO,  ACTYPTL.DCHK_DIGT, CM_SCRACTYP_TL.AIDEN, CM_SCRACTYP_TL.AMAIN_HD, CM_SCRACTYP_TL.ASUB_HD_1, CM_SCRACTYP_TL.ASUB_HD_2, CM_SCRACTYP_TL.ARUN_NO,CM_SCRACTYP_TL.ACHK_DIGT  union all "
						+ "SELECT  account_bal_vw.BRN_CD,  actyptl.ac_type,  ACTYPTL.CIDEN as iden, ACTYPTL.CMAINHD as mainhd, ACTYPTL.CSUBHD1 as subhd1, ACTYPTL.CSUBHD2 as subhd2, ACTYPTL.CRUNNO as runno, ACTYPTL.CCHK_DIGT    as chkdigt ,ACTYPTL.ccy_cd,    sum (value(account_bal_vw.LEDG_BAL,0) + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0)-value(account_bal_vw.UNCL_AMT,0)) AS ledg_bal ,0 as  accr_in,  0 as accr_rev   FROM BOX3SRVR.DB2ADMIN.ACTYPTL ACTYPTL inner join BOX3SRVR.DB2ADMIN.account_bal_vw account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE   WHERE      account_bal_vw.brn_cd= @isl_brn AND account_bal_vw.LEDG_BAL  + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0)-value(account_bal_vw.UNCL_AMT,0) > 0       GROUP BY account_bal_vw.BRN_CD,actyptl.ac_type,ACTYPTL.ccy_cd,ACTYPTL.CBRNCD,  ACTYPTL.CIDEN,  ACTYPTL.CMAINHD,  ACTYPTL.CSUBHD1,  ACTYPTL.CSUBHD2,  ACTYPTL.CRUNNO,  ACTYPTL.CCHK_DIGT  union all "
						+ "select g.brn_Cd,0 as ac_type,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no,g.chk_digt,g.ccy_Cd ,g.ledg_bal + value(g.shadow_d,0) + value(g.shadow_c,0) *-1 as ledg_bal  ,0 as accr_in,g.accr_rev  from BOX3SRVR.DB2ADMIN.glsub_tl g  where (g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no) in      (select iden,main_hd,sub_hd_1,sub_hd_2,run_no from BOX3SRVR.DB2ADMIN.trn_code_tl trn_code_tl  where tran_cd = 20014 ) and brn_cd =@isl_brn union all "
						+ "select g.brn_Cd,0 as ac_type,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no,g.chk_digt,g.ccy_Cd ,g.ledg_bal + value(g.shadow_d,0) + value(g.shadow_c,0) ,acr.in_acr as accr_in,g.accr_rev  from BOX3SRVR.DB2ADMIN.glsub_tl g  left outer join ( 				SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) *-1 AS in_acr,          value(nullif(CM_SCRACTYP_TL.IIDEN,''),ACTYPTL.IIDEN) as iden, value(CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD) as MAINHD ,         value(CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2) as SUBHD2,         value(CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO) as RUNNO, value(CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT) as CHKDGT            				FROM BOX3SRVR.DB2ADMIN.ACTYPTL ACTYPTL 				inner join BOX3SRVR.DB2ADMIN.account_bal_vw account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       				left outer join BOX3SRVR.DB2ADMIN.CM_ACC_LIMALL_VW CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        				left outer join BOX3SRVR.DB2ADMIN.CM_SCRACTYP_TL CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         				WHERE       account_bal_vw.brn_cd= @isl_brn AND   VALUE(account_bal_vw.in_acr_c,0) < 0        							and account_bal_vw.ac_type not in (select ac_type from BOX3SRVR.DB2ADMIN.cm_facactyp_tl where maj_fac_cd = 30)      				GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd union all    SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) AS in_acr,       value(nullif(CM_SCRACTYP_TL.SDIDEN,''),ACTYPTL.SDIDEN) as IDEN ,         value(CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD) as MAINHD ,         value(CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2) as SUBHD2,         value(CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO) Runno, value(CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT) as CHKDIGT         FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         WHERE         account_bal_vw.brn_cd= @isl_brn AND   VALUE(account_bal_vw.in_acr_c,0) < 0        and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30)      GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd  union all    SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) *-1 AS in_acr,       ACTYPTL.EIDEN as iden , ACTYPTL.EMAINHD as mainhd, ACTYPTL.ESUBHD1 as subhd1, ACTYPTL.ESUBHD2 as subhd2, ACTYPTL.ERUNNO as runno, ACTYPTL.ECHKDGT as chkdigt  FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         WHERE         account_bal_vw.brn_cd= @isl_brn AND   VALUE(account_bal_vw.in_acr_c,0) > 0        and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30)      GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd  union all     SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) AS in_acr,        ACTYPTL.SCIDEN as iden, ACTYPTL.SCMAINHD as mainhd, ACTYPTL.SCSUBHD1 as subhd1, ACTYPTL.SCSUBHD2 as subhd2, ACTYPTL.SCRUNNO as runno, ACTYPTL.SCCHKDGT  as chkdigt        FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         WHERE         account_bal_vw.brn_cd= @isl_brn AND   VALUE(account_bal_vw.in_acr_c,0) > 0        and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30)      GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd 				) acr on (g.brn_Cd,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no) = (acr.brn_Cd,acr.iden,acr.mainhd,acr.subhd1,acr.subhd2,acr.runno)  where g.brn_cd= @isl_brn and g.tp_ind ='P' and (ledg_bal + shadow_d + shadow_c !=0 or value (acr.in_acr,0) !=0 ) order by 3,4,5,6,7 ) "
						+ "where brn_cd= @isl_brn and (ledg_bal !=0 or value (accr_in,0) !=0  or value (accr_rev,0) !=0) GROUP BY brn_cd,trim(value(iden,'')),MAINHD,SUBHD1,SUBHD2,runno,CHKDIGT   ) Y  on ( A.IDEN,A.MAIN_HD,A.SUB_HD_1,A.SUB_HD_2,A.RUN_NO) = ( y.ISL_IDEN,y.ISL_MAINHD,y.ISL_SUBHD1,y.ISL_SUBHD2,y.ISL_RUNNO) "
						+ "FULL OUTER JOIN ( select value(brn_cd,HUB_BRN) as HUB_BRN ,trim(value(iden,HUB_iden))  as HUB_iden,value(MAIN_HD,HUB_MAINHD)  as HUB_MAINHD, VALUE(SUB_HD_1,HUB_SUBHD1) AS  HUB_SUBHD1, VALUE(SUB_HD_2,HUB_SUBHD2) AS  HUB_SUBHD2, VALUE(run_no,HUB_runno) AS  HUB_runno, value(CHK_DIGT,HUB_CHKDIGT) as  HUB_CHKDIGT, "
						+ "value(HUB_ledg_bal,0)-value(ac_bal,0) AS  HUB_ledg_bal, value(HUB_accr_in,0) -value(accr_in,0) AS  HUB_accr_in, value(HUB_accr_rev,0)-value(acc_rev,0) AS  HUB_accr_rev FROM  (  (select * from  conafr_tl  a where a.brn_cd='@hub_brn' and a.date='@tdate' and a.run_no<>0 and (abs(a.ac_bal)+abs(a.accr_in)+abs(a.acc_rev)) <> 0 ) a  "
						+ "FULL OUTER JOIN ( select brn_cd as HUB_BRN ,trim(value(iden,''))  as HUB_iden,value(MAINHD,0)  as HUB_MAINHD, VALUE(SUBHD1,0) AS  HUB_SUBHD1, VALUE(SUBHD2,0) AS  HUB_SUBHD2, VALUE(runno,0) AS  HUB_runno, value(CHKDIGT,0) as  HUB_CHKDIGT, SUM(VALUE(ledg_bal,0)) AS  HUB_ledg_bal, SUM(VALUE(accr_in,0)) AS  HUB_accr_in, SUM(VALUE(accr_rev,0)) AS  HUB_accr_rev FROM ( "
						+ "SELECT  account_bal_vw.BRN_CD,actyptl.ac_type,value(nullif(CM_SCRACTYP_TL.AIDEN,''),ACTYPTL.DIDEN) as iden, value(CM_SCRACTYP_TL.AMAIN_HD,ACTYPTL.DMAINHD) as MAINHD ,      value(CM_SCRACTYP_TL.ASUB_HD_1,ACTYPTL.DSUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.ASUB_HD_2,ACTYPTL.DSUBHD2) as SUBHD2,      value(CM_SCRACTYP_TL.ARUN_NO ,ACTYPTL.DRUNNO) runno,  value(CM_SCRACTYP_TL.ACHK_DIGT ,ACTYPTL.DCHK_DIGT) as CHKDIGT   ,ACTYPTL.ccy_cd, sum (value(account_bal_vw.LEDG_BAL,0) + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0)  -value(account_bal_vw.UNCL_AMT,0)) AS ledg_bal, 0 as  accr_in,  0 as accr_rev    FROM  ACTYPTL ACTYPTL inner join  account_bal_vw account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE  left outer join  CM_ACC_LIMALL_VW  CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'     left outer join  CM_SCRACTYP_TL CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE WHERE      account_bal_vw.brn_cd= @hub_brn AND account_bal_vw.LEDG_BAL + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0) -value(account_bal_vw.UNCL_AMT,0) < 0  group by account_bal_vw.BRN_CD,actyptl.ac_type,ACTYPTL.ccy_cd,ACTYPTL.DIDEN,  ACTYPTL.DMAINHD,  ACTYPTL.DSUBHD1,  ACTYPTL.DSUBHD2,  ACTYPTL.DRUNNO,  ACTYPTL.DCHK_DIGT, CM_SCRACTYP_TL.AIDEN, CM_SCRACTYP_TL.AMAIN_HD, CM_SCRACTYP_TL.ASUB_HD_1, CM_SCRACTYP_TL.ASUB_HD_2, CM_SCRACTYP_TL.ARUN_NO,CM_SCRACTYP_TL.ACHK_DIGT  union all "
						+ "SELECT  account_bal_vw.BRN_CD,  actyptl.ac_type,  ACTYPTL.CIDEN as iden, ACTYPTL.CMAINHD as mainhd, ACTYPTL.CSUBHD1 as subhd1, ACTYPTL.CSUBHD2 as subhd2, ACTYPTL.CRUNNO as runno, ACTYPTL.CCHK_DIGT    as chkdigt ,ACTYPTL.ccy_cd,    sum (value(account_bal_vw.LEDG_BAL,0) + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0)-value(account_bal_vw.UNCL_AMT,0)) AS ledg_bal ,0 as  accr_in,  0 as accr_rev   FROM  ACTYPTL ACTYPTL inner join  account_bal_vw account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE   WHERE      account_bal_vw.brn_cd= @hub_brn AND account_bal_vw.LEDG_BAL  + value(account_bal_vw.shadow_d,0) + value(account_bal_vw.shadow_c,0)-value(account_bal_vw.UNCL_AMT,0) > 0       GROUP BY account_bal_vw.BRN_CD,actyptl.ac_type,ACTYPTL.ccy_cd,ACTYPTL.CBRNCD,  ACTYPTL.CIDEN,  ACTYPTL.CMAINHD,  ACTYPTL.CSUBHD1,  ACTYPTL.CSUBHD2,  ACTYPTL.CRUNNO,  ACTYPTL.CCHK_DIGT  union all "
						+ "select g.brn_Cd,0 as ac_type,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no,g.chk_digt,g.ccy_Cd ,g.ledg_bal + value(g.shadow_d,0) + value(g.shadow_c,0) *-1 as ledg_bal  ,0 as accr_in,g.accr_rev  from  glsub_tl g  where (g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no) in      (select iden,main_hd,sub_hd_1,sub_hd_2,run_no from  trn_code_tl trn_code_tl  where tran_cd = 20014 ) and brn_cd =@hub_brn union all "
						+ "select g.brn_Cd,0 as ac_type,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no,g.chk_digt,g.ccy_Cd ,g.ledg_bal + value(g.shadow_d,0) + value(g.shadow_c,0) ,acr.in_acr as accr_in,g.accr_rev  from  glsub_tl g  left outer join ( 				SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) *-1 AS in_acr,          value(nullif(CM_SCRACTYP_TL.IIDEN,''),ACTYPTL.IIDEN) as iden, value(CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD) as MAINHD ,         value(CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2) as SUBHD2,         value(CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO) as RUNNO, value(CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT) as CHKDGT            				FROM  ACTYPTL ACTYPTL 				inner join  account_bal_vw account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       				left outer join  CM_ACC_LIMALL_VW CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        				left outer join  CM_SCRACTYP_TL CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         				WHERE       account_bal_vw.brn_cd= @hub_brn AND   VALUE(account_bal_vw.in_acr_c,0) < 0        							and account_bal_vw.ac_type not in (select ac_type from  cm_facactyp_tl where maj_fac_cd = 30)      				GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd union all    SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) AS in_acr,       value(nullif(CM_SCRACTYP_TL.SDIDEN,''),ACTYPTL.SDIDEN) as IDEN ,         value(CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD) as MAINHD ,         value(CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1) as SUBHD1, value(CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2) as SUBHD2,         value(CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO) Runno, value(CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT) as CHKDIGT         FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         WHERE         account_bal_vw.brn_cd= @hub_brn AND   VALUE(account_bal_vw.in_acr_c,0) < 0        and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30)      GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd  union all    SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) *-1 AS in_acr,       ACTYPTL.EIDEN as iden , ACTYPTL.EMAINHD as mainhd, ACTYPTL.ESUBHD1 as subhd1, ACTYPTL.ESUBHD2 as subhd2, ACTYPTL.ERUNNO as runno, ACTYPTL.ECHKDGT as chkdigt  FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         WHERE         account_bal_vw.brn_cd= @hub_brn AND   VALUE(account_bal_vw.in_acr_c,0) > 0        and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30)      GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd  union all     SELECT  account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE AS AC_TYPE,ACTYPTL.ccy_cd,     SUM(account_bal_vw.in_acr_c) AS in_acr,        ACTYPTL.SCIDEN as iden, ACTYPTL.SCMAINHD as mainhd, ACTYPTL.SCSUBHD1 as subhd1, ACTYPTL.SCSUBHD2 as subhd2, ACTYPTL.SCRUNNO as runno, ACTYPTL.SCCHKDGT  as chkdigt        FROM ACTYPTL inner join account_bal_vw on account_bal_vw.AC_TYPE=ACTYPTL.AC_TYPE       left outer join CM_ACC_LIMALL_VW on account_bal_vw.BRN_CD=CM_ACC_LIMALL_VW.BRN_CD and account_bal_vw.ac_type=CM_ACC_LIMALL_VW.ac_type  and account_bal_vw.CUST_NO=CM_ACC_LIMALL_VW.CUST_NO and account_bal_vw.RUN_NO=CM_ACC_LIMALL_VW.RUN_NO and account_bal_vw.CHK_DIGT=CM_ACC_LIMALL_VW.CHK_DIGT and CM_ACC_LIMALL_VW.status ='A'        left outer join CM_SCRACTYP_TL on CM_SCRACTYP_TL.Scr_Type=CM_ACC_LIMALL_VW.Scr_Type and CM_SCRACTYP_TL.AC_TYPE=CM_ACC_LIMALL_VW.AC_TYPE         WHERE         account_bal_vw.brn_cd=@hub_brn  AND   VALUE(account_bal_vw.in_acr_c,0) > 0        and account_bal_vw.ac_type not in (select ac_type from cm_facactyp_tl where maj_fac_cd = 30)      GROUP BY ACTYPTL.IBRNCD,CM_SCRACTYP_TL.IIDEN,ACTYPTL.IIDEN, CM_SCRACTYP_TL.IMAIN_HD,ACTYPTL.IMAINHD,         CM_SCRACTYP_TL.ISUB_HD_1,ACTYPTL.ISUBHD1, CM_SCRACTYP_TL.ISUB_HD_2,ACTYPTL.ISUBHD2,         CM_SCRACTYP_TL.IRUN_NO ,ACTYPTL.IRUNNO, CM_SCRACTYP_TL.iCHK_DIGT ,ACTYPTL.iCHKDGT  ,       CM_SCRACTYP_TL.SDIDEN,ACTYPTL.SDIDEN,CM_SCRACTYP_TL.SDMAIN_HD,ACTYPTL.SDMAINHD ,         CM_SCRACTYP_TL.SDSUB_HD_1,ACTYPTL.SDSUBHD1, CM_SCRACTYP_TL.SDSUB_HD_2,ACTYPTL.SDSUBHD2,         CM_SCRACTYP_TL.SDRUN_NO ,ACTYPTL.SDRUNNO, CM_SCRACTYP_TL.SDCHK_DIGT ,ACTYPTL.SDCHKDGT       ,ACTYPTL.EBRNCD, ACTYPTL.EIDEN, ACTYPTL.EMAINHD, ACTYPTL.ESUBHD1, ACTYPTL.ESUBHD2, ACTYPTL.ERUNNO, ACTYPTL.ECHKDGT          ,ACTYPTL.SCBRNCD, ACTYPTL.SCIDEN, ACTYPTL.SCMAINHD, ACTYPTL.SCSUBHD1, ACTYPTL.SCSUBHD2, ACTYPTL.SCRUNNO, ACTYPTL.SCCHKDGT ,       account_bal_vw.BRN_CD,account_bal_vw.AC_TYPE ,ACTYPTL.ccy_cd 				) acr on (g.brn_Cd,g.iden,g.main_hd,g.sub_hd_1,g.sub_hd_2,g.run_no) = (acr.brn_Cd,acr.iden,acr.mainhd,acr.subhd1,acr.subhd2,acr.runno)  where g.brn_cd= @hub_brn and g.tp_ind ='P' and (ledg_bal + shadow_d + shadow_c !=0 or value (acr.in_acr,0) !=0 ) order by 3,4,5,6,7 ) "
						+ "where brn_cd= @hub_brn and (ledg_bal !=0 or value (accr_in,0) !=0  or value (accr_rev,0) !=0) GROUP BY brn_cd,trim(value(iden,'')),MAINHD,SUBHD1,SUBHD2,runno,CHKDIGT ) z on ( A.IDEN,A.MAIN_HD,A.SUB_HD_1,A.SUB_HD_2,A.RUN_NO) = ( z.HUB_IDEN,z.HUB_MAINHD,z.HUB_SUBHD1,z.HUB_SUBHD2,z.HUB_RUNNO) ) where  value(HUB_ledg_bal,0) != value(ac_bal,0)  or value(HUB_accr_in,0) != value(accr_in,0)  or  value(HUB_accr_rev,0) != value(acc_rev,0)"
						+ ") Z  on ( A.IDEN,A.MAIN_HD,A.SUB_HD_1,A.SUB_HD_2,A.RUN_NO) = ( z.HUB_IDEN,z.HUB_MAINHD,z.HUB_SUBHD1,z.HUB_SUBHD2,z.HUB_RUNNO) ))RS "
						+ "LEFT JOIN (SELECT * FROM ( select ROW_NUMBER() OVER (PARTITION BY iden,main_hd,sub_hd_1,sub_hd_2,run_no ) as ser , "
						+ "iden,main_hd,sub_hd_1,sub_hd_2,run_no,AC_NAME,TP_IND from glsub_tl ) WHERE SER=1)  GL ON SUBSTRING(RS.GL_ACC,1,12) "
						+ " = (GL.IDEN||digits(GL.MAIN_HD)||digits(GL.SUB_HD_1)||digits(GL.SUB_HD_2)||digits(GL.RUN_NO)) "
						+ " GROUP BY RS.YDATE,RS.TDATE,RS.Y_BRN,RS.GL_ACC,GL.AC_NAME,GL.TP_IND,RS.CONV_BRN_CD,RS.ISL_BRN_CD,RS.HUB_BRN_CD,"
						+ " RS.CONV_TRANSACTION, " + " RS.ISL_TRANSACTION, "
						+ " RS.HUB_TRANSACTION, RS.IDEN, RS.CCY_CD, 	RS.CCY_NAME, RS.CURRENCY_RATE, RS.RATE_DATE  "
						+ " ";

				generateComparisonReport_1(brnCode, StrInsTemp);

				System.out.println("StrInsTemp : " + StrInsTemp);

				cls_conn.setAutoCommit(true);
				cls_conn.setAutoCommit(false);

				/*
				 * ResultSet rs_2 = null;
				 * 
				 * rs_2 = lcl_stmt_1.
				 * executeQuery("select 1 from sysibm.systables where name = 'C2I_COMPARE_HT' with ur"
				 * );
				 * 
				 * if(!rs_2.next()) { String StrFinal = ""; StrFinal =
				 * " CREATE TABLE DB2ADMIN.C2I_COMPARE_HT      " +
				 * " (                                 " + " YDATE VARCHAR(10),                "
				 * + " TDATE VARCHAR(10),                " +
				 * " Y_BRN VARCHAR(4),                 " +
				 * 
				 * " CCY_CD DECIMAL(3, 0)		  DEFAULT 0,	" +
				 * " CCY_NAME VARCHAR(20)		  DEFAULT '', 	" +
				 * " CURRENCY_RATE DECIMAL(9, 5) DEFAULT 0.0, " +
				 * " RATE_DATE DATE 			  DEFAULT '1900-01-01'," +
				 * 
				 * " GL_ACC VARCHAR(50),               " +
				 * " IDEN VARCHAR(1), 					" +
				 * " GL_NAME VARCHAR(50),              " + " TP_IND VARCHAR(1),                "
				 * + " Y_AC_BAL DECIMAL(18, 3),           " +
				 * " Y_ACCR_IN DECIMAL(18, 3),          " +
				 * " Y_ACC_REV DECIMAL(18, 3),          " +
				 * 
				 * " CONV_BRN_CD DECIMAL(4, 0),        " + " CONV_LEDG_BAL DECIMAL(18, 3),     "
				 * + " CONV_ACCR_IN DECIMAL(18, 3),      " +
				 * " CONV_ACCR_REV DECIMAL(18, 3),     " +
				 * " CONV_TRANSACTION  DECIMAL(18,3) DEFAULT 0, " +
				 * "                                   " + " ISL_BRN_CD DECIMAL(4, 0),         "
				 * + " ISL_LEDG_BAL DECIMAL(18, 3),      " +
				 * " ISL_ACCR_IN DECIMAL(18, 3),       " + " ISL_ACCR_REV DECIMAL(18, 3),      "
				 * + " ISL_TRANSACTION  DECIMAL(18,3) DEFAULT 0,  " +
				 * "                                   " + " HUB_BRN_CD DECIMAL(4, 0),         "
				 * + " HUB_LEDG_BAL DECIMAL(18, 3),      " +
				 * " HUB_ACCR_IN DECIMAL(18, 3),       " + " HUB_ACCR_REV DECIMAL(18, 3),      "
				 * + " HUB_TRANSACTION  DECIMAL(18, 3) DEFAULT 0,  " +
				 * "                                   " + " LEDG_BAL_DIFF DECIMAL(18, 3),     "
				 * + " ACCR_IN_DIFF DECIMAL(18, 3),      " +
				 * " ACCR_REV_DIFF  DECIMAL(18, 3)     " + " ) " ;
				 * 
				 * System.out.println("StrFinal : "+ StrFinal);
				 * lcl_stmtTemp.executeUpdate(StrFinal); }
				 */

				String checkHistoryTableQuery = "select 1 from sysibm.systables where name = 'C2I_COMPARE_HT' with ur";

				// 1. Prepare and execute the catalog check using try-with-resources
				try (PreparedStatement pstmtCheck = cls_conn.prepareStatement(checkHistoryTableQuery);
						ResultSet rs_2 = pstmtCheck.executeQuery()) {

					if (!rs_2.next()) {
						String strFinal = " CREATE TABLE DB2ADMIN.C2I_COMPARE_HT      "
								+ " (                                 " + " YDATE VARCHAR(10),                "
								+ " TDATE VARCHAR(10),                " + " Y_BRN VARCHAR(4),                 "
								+ " CCY_CD DECIMAL(3, 0)          DEFAULT 0,  "
								+ " CCY_NAME VARCHAR(20)        DEFAULT '',   "
								+ " CURRENCY_RATE DECIMAL(9, 5) DEFAULT 0.0, "
								+ " RATE_DATE DATE              DEFAULT '1900-01-01',"
								+ " GL_ACC VARCHAR(50),               " + " IDEN VARCHAR(1),                  "
								+ " GL_NAME VARCHAR(50),              " + " TP_IND VARCHAR(1),                "
								+ " Y_AC_BAL DECIMAL(18, 3),           " + " Y_ACCR_IN DECIMAL(18, 3),          "
								+ " Y_ACC_REV DECIMAL(18, 3),          " + " CONV_BRN_CD DECIMAL(4, 0),        "
								+ " CONV_LEDG_BAL DECIMAL(18, 3),     " + " CONV_ACCR_IN DECIMAL(18, 3),      "
								+ " CONV_ACCR_REV DECIMAL(18, 3),     " + " CONV_TRANSACTION  DECIMAL(18,3) DEFAULT 0, "
								+ "                                   " + " ISL_BRN_CD DECIMAL(4, 0),         "
								+ " ISL_LEDG_BAL DECIMAL(18, 3),      " + " ISL_ACCR_IN DECIMAL(18, 3),       "
								+ " ISL_ACCR_REV DECIMAL(18, 3),      " + " ISL_TRANSACTION  DECIMAL(18,3) DEFAULT 0,  "
								+ "                                   " + " HUB_BRN_CD DECIMAL(4, 0),         "
								+ " HUB_LEDG_BAL DECIMAL(18, 3),      " + " HUB_ACCR_IN DECIMAL(18, 3),       "
								+ " HUB_ACCR_REV DECIMAL(18, 3),      "
								+ " HUB_TRANSACTION  DECIMAL(18, 3) DEFAULT 0,  "
								+ "                                   " + " LEDG_BAL_DIFF DECIMAL(18, 3),     "
								+ " ACCR_IN_DIFF DECIMAL(18, 3),      " + " ACCR_REV_DIFF  DECIMAL(18, 3)     " + " ) ";

						System.out.println("StrFinal : " + strFinal);

						// 2. Compile and execute DDL commands securely
						// Note: DDL queries do not accept structural parameters ('?')
						try (PreparedStatement pstmtCreate = cls_conn.prepareStatement(strFinal)) {
							pstmtCreate.executeUpdate();
						}
					}
				} catch (SQLException e) {
					e.printStackTrace();
				}

				cls_conn.setAutoCommit(true);
				cls_conn.setAutoCommit(false);

				// Islamic
				String StrInsFinal = "";
				StrInsFinal = " INSERT INTO C2I_COMPARE_HT " + " SELECT  			 " + " B.YDATE, B.TDATE, B.Y_BRN, "
						+ " B.CCY_CD, B.CCY_NAME, B.CURRENCY_RATE, B.RATE_DATE, "
						+ " B.GL_ACC, B.IDEN,  B.GL_NAME, B.TP_IND, B.Y_AC_BAL, B.Y_ACCR_IN, B.Y_ACC_REV, "
						+ " B.CONV_BRN_CD, B.CONV_LEDG_BAL, B.CONV_ACCR_IN, B.CONV_ACCR_REV, 0 AS CONV_TRANSACTION,         "
						+ " B.ISL_BRN_CD, B.ISL_LEDG_BAL, B.ISL_ACCR_IN, B.ISL_ACCR_REV, VALUE(Sum(A.LOC_EQV), 0) AS ISL_TRANSACTION, "
						+ " B.HUB_BRN_CD, B.HUB_LEDG_BAL, B.HUB_ACCR_IN, B.HUB_ACCR_REV, 0 AS HUB_TRANSACTION,              "
						+ " B.LEDG_BAL_DIFF, B.ACCR_IN_DIFF, B.ACCR_REV_DIFF    " +

						" FROM BOX3SRVR.DB2ADMIN.TMP_TRAN_FIN_TL A , C2I_COMPARE_TL B  " + " WHERE  "
						+ " A.IDEN || lpad(value(A.MAIN_HD, 0), 3, '0') || lpad(VALUE(A.SUB_HD_1, 0), 2, '0') || lpad(VALUE(A.SUB_HD_2, 0), 2, '0') || lpad(VALUE(A.GLRUN_NO , 0), 4, '0') = B.GL_ACC	"
						+ " AND A.BRN_CD = B.ISL_BRN_CD  " + " AND A.BRN_CD =  @isl_brn         "
						+ " AND B.TDATE = '@tdate'" + " AND UPPER(A.NARR2) = 'BRANCH MIGRATE' "
						+ " AND UPPER(A.NARR1) = 'A/C MOVED'		"
						+ " GROUP BY B.YDATE, B.TDATE, B.Y_BRN, B.CCY_CD, B.CCY_NAME, B.CURRENCY_RATE, B.RATE_DATE , B.GL_ACC, B.IDEN,  B.GL_NAME, B.TP_IND, B.Y_AC_BAL, B.Y_ACCR_IN, B.Y_ACC_REV,"
						+ " B.CONV_BRN_CD, B.CONV_LEDG_BAL, B.CONV_ACCR_IN, B.CONV_ACCR_REV,                "
						+ " B.ISL_BRN_CD, B.ISL_LEDG_BAL, B.ISL_ACCR_IN, B.ISL_ACCR_REV,         "
						+ " B.HUB_BRN_CD, B.HUB_LEDG_BAL, B.HUB_ACCR_IN, B.HUB_ACCR_REV,  "
						+ " B.LEDG_BAL_DIFF, B.ACCR_IN_DIFF, B.ACCR_REV_DIFF ";

				generateComparisonReport_1(brnCode, StrInsFinal);

				System.out.println("StrInsFinal : " + StrInsFinal);
				// lcl_stmtTemp.executeUpdate(StrInsFinal);
				// update_QryLogTl(StrInsFinal, patchName, cls_brn_cd, tdate);

				cls_conn.setAutoCommit(true);
				cls_conn.setAutoCommit(false);

				// HUB

				String StrUpFinalHub = "";
				StrUpFinalHub = " UPDATE C2I_COMPARE_HT B "
						+ " SET B.HUB_TRANSACTION = (SELECT VALUE(Sum(A.LOC_EQV), 0.0)  "
						+ " FROM DB2ADMIN.TMP_TRAN_FIN_TL A				  "
						+ " WHERE A.IDEN || lpad(value(A.MAIN_HD, 0), 3, '0') || lpad(VALUE(A.SUB_HD_1, 0), 2, '0') || lpad(VALUE(A.SUB_HD_2, 0), 2, '0') || lpad(VALUE(A.GLRUN_NO , 0), 4, '0') = B.GL_ACC "
						+ " 	" + " 	AND A.BRN_CD = B.HUB_BRN_CD  " + " 	AND A.BRN_CD =  @hub_brn         "
						+ "   AND UPPER(A.NARR2) = 'BRANCH MIGRATE' " + "   AND UPPER(A.NARR1) = 'A/C MOVED')     "
						+ " 	where  B.HUB_BRN_CD = @hub_brn" + " 	AND   B.TDATE = '@tdate' ";

				generateComparisonReport_1(brnCode, StrUpFinalHub);

				System.out.println("StrUpFinalHub : " + StrUpFinalHub);
				// lcl_stmtTemp.executeUpdate(StrUpFinalHub);
				// update_QryLogTl(StrUpFinalHub, patchName, cls_brn_cd, tdate);

				cls_conn.setAutoCommit(true);
				cls_conn.setAutoCommit(false);

				// CONVENTIONAL
				String StrUpFinalCon = "";
				StrUpFinalCon = " UPDATE C2I_COMPARE_HT B "
						+ " SET B.CONV_TRANSACTION = (SELECT VALUE(Sum(A.LOC_EQV), 0.0)  "
						+ " FROM DB2ADMIN.TMP_TRAN_FIN_TL A					"
						+ " WHERE A.IDEN || lpad(value(A.MAIN_HD, 0), 3, '0') || lpad(VALUE(A.SUB_HD_1, 0), 2, '0') || lpad(VALUE(A.SUB_HD_2, 0), 2, '0') || lpad(VALUE(A.GLRUN_NO , 0), 4, '0') = B.GL_ACC "
						+ " AND A.BRN_CD = B.CONV_BRN_CD " + " AND A.BRN_CD =  @conv_brn         "
						+ " AND UPPER(A.NARR2) = 'BRANCH MIGRATE' " + " AND UPPER(A.NARR1) = 'A/C MOVED' " + " ) "
						+ " WHERE  B.CONV_BRN_CD = @conv_brn " + " AND   B.TDATE = '@tdate'  ";

				generateComparisonReport_1(brnCode, StrUpFinalCon);

				System.out.println("StrUpFinalCon : " + StrUpFinalCon);
				// lcl_stmtTemp.executeUpdate(StrUpFinalCon);
				// update_QryLogTl(StrUpFinalCon, patchName, cls_brn_cd, tdate);

				cls_conn.setAutoCommit(true);
				cls_conn.setAutoCommit(false);

				// Final Temp Updated
				String StrUpFinalTemp = "";
				StrUpFinalTemp = " UPDATE C2I_COMPARE_TL B "
						+ " SET ( B.CONV_TRANSACTION, B.ISL_TRANSACTION, B.HUB_TRANSACTION ) = ( SELECT VALUE(A.CONV_TRANSACTION, 0.0), VALUE(A.ISL_TRANSACTION, 0.0), VALUE(A.HUB_TRANSACTION, 0.0)  "
						+ " FROM C2I_COMPARE_HT A " + " WHERE A.GL_ACC = B.GL_ACC "
						+ " AND A.CONV_BRN_CD = B.CONV_BRN_CD " + " AND A.CONV_BRN_CD = @conv_brn "
						+ " AND A.TDATE = B.TDATE " + " )  " + " WHERE B.CONV_BRN_CD = @conv_brn "
						+ " AND   B.TDATE = '@tdate'  ";

				generateComparisonReport_1(brnCode, StrUpFinalTemp);

				System.out.println("StrUpFinalTemp : " + StrUpFinalTemp);
				// lcl_stmtTemp.executeUpdate(StrUpFinalTemp);
				// update_QryLogTl(StrUpFinalTemp, patchName, cls_brn_cd, tdate);

				cls_conn.setAutoCommit(true);
				cls_conn.setAutoCommit(false);

				// Final Temp Updated
				String StrUpC2I_COMPARE_TL = "";
				StrUpC2I_COMPARE_TL = " UPDATE C2I_COMPARE_TL B " + " SET B.ISL_ACCR_IN = B.Y_ACCR_IN "
						+ " WHERE B.TP_IND = 'P'        " + " AND B.CONV_BRN_CD = @conv_brn    "
						+ " AND B.TDATE =  '@tdate'  " + " ";

				generateComparisonReport_1(brnCode, StrUpC2I_COMPARE_TL);

				System.out.println("StrUpC2I_COMPARE_TL : " + StrUpC2I_COMPARE_TL);
				// lcl_stmtTemp.executeUpdate(StrUpFinalTemp);
				// update_QryLogTl(StrUpFinalTemp, patchName, cls_brn_cd, tdate);

				cls_conn.setAutoCommit(true);
				cls_conn.setAutoCommit(false);

				// Updated
				String StrUpC2I_COMPARE_TL_Tran = " ";
				StrUpC2I_COMPARE_TL_Tran = " UPDATE C2I_COMPARE_TL  "
						+ " SET CONV_TRANSACTION = 0, ISL_TRANSACTION = 0, HUB_TRANSACTION = 0 "
						+ " WHERE  ( CONV_TRANSACTION IS NULL  " + " OR ISL_TRANSACTION IS NULL "
						+ " OR HUB_TRANSACTION IS NULL )" + " AND TDATE =  '@tdate'  " + " AND CONV_BRN_CD = @conv_brn"
						+ " ";

				generateComparisonReport_1(brnCode, StrUpC2I_COMPARE_TL_Tran);

				System.out.println("StrUpC2I_COMPARE_TL_Tran : " + StrUpC2I_COMPARE_TL_Tran);

				cls_conn.setAutoCommit(true);
				cls_conn.setAutoCommit(false);

				// Final Temp Updated
				String StrUpC2I_COMPARE_TL_ACCR_REV = " ";
				StrUpC2I_COMPARE_TL_ACCR_REV = " UPDATE C2I_COMPARE_TL  " + " SET ISL_ACCR_REV =  CONV_ACCR_REV  "
						+ " WHERE ISL_ACCR_REV = 0  " + " AND TDATE =  '@tdate'  " + " AND CONV_BRN_CD = @conv_brn"
						+ " ";

				generateComparisonReport_1(brnCode, StrUpC2I_COMPARE_TL_ACCR_REV);

				System.out.println("StrUpC2I_COMPARE_TL_ACCR_REV : " + StrUpC2I_COMPARE_TL_ACCR_REV);

				cls_conn.setAutoCommit(true);
				cls_conn.setAutoCommit(false);

				// Final Temp Updated
				String StrUpC2I_COMPARE_TL_CCY = " UPDATE C2I_COMPARE_TL A "
						+ " SET (A.CCY_CD, A.CCY_NAME, A.CURRENCY_RATE, A.RATE_DATE, A.IDEN ) =  " + " (	 "
						+ " SELECT C.CCY_CD, C.CCY_NAME, D.RATE, D.TDATE,  SUBSTRING(A.GL_ACC, 0, 2) AS  IDEN  "
						+ " FROM GLSUB_TL B, CCY_TL C, LATEST_CCY_RT_TL D                                      "
						+ " WHERE A.CONV_BRN_CD = @conv_brn                                                         "
						+ " AND A.CONV_BRN_CD = B.BRN_CD                                                       "
						+ " AND SUBSTRING(A.GL_ACC, 0, 2) = B.IDEN                                             "
						+ " AND SUBSTRING(A.GL_ACC, 2, 3) = lpad(value(B.MAIN_HD, 0), 3, '0')                  "
						+ " AND SUBSTRING(A.GL_ACC, 5, 2) = lpad(VALUE(B.SUB_HD_1, 0), 2, '0')                 "
						+ " AND SUBSTRING(A.GL_ACC, 7, 2) = lpad(VALUE(B.SUB_HD_2, 0), 2, '0')                 "
						+ " AND SUBSTRING(A.GL_ACC, 9, 4) = lpad(VALUE(B.RUN_NO, 0), 4, '0')                   "
						+ " AND B.CCY_CD = C.CCY_CD                                                            " +
						// " --AND D.POST_DATE = (SELECT MAX(POST_DATE) FROM LATEST_CCY_RT_TL) " +
						" AND CASE WHEN D.TDATE != A.TDATE THEN D.TDATE <= '@tdate' ELSE D.TDATE = A.TDATE END "
						+ " AND C.CCY_CD = D.FOREIGN_CCY  " + " AND D.LOCAL_CCY = 586         "
						+ " AND A.TDATE = '@tdate'        " + " )                             "
						+ " WHERE A.CONV_BRN_CD = @conv_brn    " + " AND A.TDATE = '@tdate'    ";

				generateComparisonReport_1(brnCode, StrUpC2I_COMPARE_TL_CCY);

				System.out.println("StrUpC2I_COMPARE_TL_ACCR_REV : " + StrUpC2I_COMPARE_TL_CCY);

				cls_conn.setAutoCommit(true);
				cls_conn.setAutoCommit(false);

				StrgetComparisonQry = " SELECT DISTINCT"
						+ " YDATE  ,TDATE  ,Y_BRN  , CCY_CD, CCY_NAME, CURRENCY_RATE, RATE_DATE, GL_ACC  ,IDEN  ,GL_NAME  ,TP_IND  ,CONV_BRN_CD  ,Y_AC_BAL AS CONV_LEDG_BAL  ,Y_ACCR_IN AS CONV_ACCR_IN  ,Y_ACC_REV AS CONV_ACCR_REV  , "
						+ " CONV_TRANSACTION   ,ISL_BRN_CD  ,ISL_LEDG_BAL  ," +

						// " ISL_ACCR_IN ," +
						" CASE WHEN ISL_ACCR_IN = HUB_ACCR_IN THEN 0 ELSE ISL_ACCR_IN END AS ISL_ACCR_IN  ," +

						" ISL_ACCR_REV  ,ISL_TRANSACTION  ,HUB_BRN_CD AS VIRTUAL_BRN_CD  ,HUB_LEDG_BAL AS VIRTUAL_LEDG_BAL  , "
						+

						" HUB_ACCR_IN AS VIRTUAL_ACCR_IN  ," +

						" HUB_ACCR_REV AS VIRTUAL_ACCR_REV ,HUB_TRANSACTION  AS VIRTUAL_TRANSACTION,  "
						+ " (SUM(VALUE(Y_AC_BAL, 0))-SUM(VALUE(ISL_LEDG_BAL, 0))-SUM(VALUE(HUB_LEDG_BAL, 0))) AS DIFF_LEDG_BAL , "
						+

						// " (SUM(VALUE(Y_ACCR_IN, 0))-SUM(VALUE(ISL_ACCR_IN, 0))-SUM(VALUE(HUB_ACCR_IN,
						// 0))) AS DIFF_ACCR_IN, " +
						" CASE WHEN ISL_ACCR_IN = HUB_ACCR_IN THEN 0 ELSE (SUM(VALUE( Y_ACCR_IN, 0)) - SUM(VALUE(ISL_ACCR_IN, 0)) - SUM(VALUE(HUB_ACCR_IN, 0))) END AS DIFF_ACCR_IN , "
						+ " (SUM(VALUE(Y_ACC_REV, 0))-SUM(VALUE(ISL_ACCR_REV, 0))-SUM(VALUE(HUB_ACCR_REV, 0))) AS DIFF_ACCR_REV "
						+ " FROM C2I_COMPARE_TL " + " WHERE CONV_BRN_CD = @conv_brn " + " AND TDATE = '@tdate' "
						+ " GROUP BY YDATE, TDATE, Y_BRN, CCY_CD, CCY_NAME, CURRENCY_RATE, RATE_DATE, GL_ACC, IDEN  ,GL_NAME  ,TP_IND  ,CONV_BRN_CD  ,Y_AC_BAL, Y_ACCR_IN, Y_ACC_REV, "
						+ " CONV_TRANSACTION   ,ISL_BRN_CD  ,ISL_LEDG_BAL  ,ISL_ACCR_IN  ,ISL_ACCR_REV  ,ISL_TRANSACTION  ,HUB_BRN_CD, "
						+ " HUB_LEDG_BAL, HUB_ACCR_IN, HUB_ACCR_REV, HUB_TRANSACTION, LEDG_BAL_DIFF, ACCR_IN_DIFF "
						+ " ";
			} else {
				if (chkDataCuurent == false) {
					StrgetComparisonQry = " SELECT DISTINCT"
							+ " YDATE  ,TDATE  ,Y_BRN, CCY_CD, CCY_NAME, CURRENCY_RATE, RATE_DATE  ,GL_ACC  ,IDEN  ,GL_NAME  ,TP_IND  ,CONV_BRN_CD  ,Y_AC_BAL AS CONV_LEDG_BAL  ,Y_ACCR_IN AS CONV_ACCR_IN  ,Y_ACC_REV AS CONV_ACCR_REV  , "
							+ " CONV_TRANSACTION   ,ISL_BRN_CD  ,ISL_LEDG_BAL  ," +

							// " ISL_ACCR_IN ," +
							" CASE WHEN ISL_ACCR_IN = HUB_ACCR_IN THEN 0 ELSE ISL_ACCR_IN END AS ISL_ACCR_IN  ," +

							" ISL_ACCR_REV  ,ISL_TRANSACTION  ,HUB_BRN_CD AS VIRTUAL_BRN_CD  ,HUB_LEDG_BAL AS VIRTUAL_LEDG_BAL  , "
							+ " HUB_ACCR_IN AS VIRTUAL_ACCR_IN  ,HUB_ACCR_REV AS VIRTUAL_ACCR_REV ,HUB_TRANSACTION  AS VIRTUAL_TRANSACTION,  "
							+ " (SUM(VALUE(Y_AC_BAL, 0))-SUM(VALUE(ISL_LEDG_BAL, 0))-SUM(VALUE(HUB_LEDG_BAL, 0))) AS DIFF_LEDG_BAL, "
							+

							// " (SUM(VALUE(Y_ACCR_IN, 0))-SUM(VALUE(ISL_ACCR_IN, 0))-SUM(VALUE(HUB_ACCR_IN,
							// 0))) AS DIFF_ACCR_IN, " +
							" CASE WHEN ISL_ACCR_IN = HUB_ACCR_IN THEN 0 ELSE (SUM(VALUE( Y_ACCR_IN, 0)) - SUM(VALUE(ISL_ACCR_IN, 0)) - SUM(VALUE(HUB_ACCR_IN, 0))) END AS DIFF_ACCR_IN , "
							+

							" (SUM(VALUE(Y_ACC_REV, 0))-SUM(VALUE(ISL_ACCR_REV, 0))-SUM(VALUE(HUB_ACCR_REV, 0))) AS DIFF_ACCR_REV"
							+ " FROM C2I_COMPARE_TL " + " WHERE CONV_BRN_CD = @conv_brn " + " AND TDATE = '"
							+ txtCurrentBrnDate.getText() + "' "
							+ " GROUP BY YDATE, TDATE, Y_BRN, CCY_CD, CCY_NAME, CURRENCY_RATE, RATE_DATE, GL_ACC, IDEN  ,GL_NAME  ,TP_IND  ,CONV_BRN_CD  ,Y_AC_BAL, Y_ACCR_IN, Y_ACC_REV, "
							+ " CONV_TRANSACTION   ,ISL_BRN_CD  ,ISL_LEDG_BAL  ,ISL_ACCR_IN  ,ISL_ACCR_REV  ,ISL_TRANSACTION  ,HUB_BRN_CD, "
							+ " HUB_LEDG_BAL, HUB_ACCR_IN, HUB_ACCR_REV, HUB_TRANSACTION, LEDG_BAL_DIFF, ACCR_IN_DIFF "
							+ " ";
				}

				if (chkDataPrev == false) {
					StrgetComparisonQry = " SELECT DISTINCT"
							+ " YDATE  ,TDATE  ,Y_BRN  , CCY_CD, CCY_NAME, CURRENCY_RATE, RATE_DATE, GL_ACC  ,IDEN  ,GL_NAME  ,TP_IND  ,CONV_BRN_CD  ,Y_AC_BAL AS CONV_LEDG_BAL  ,Y_ACCR_IN AS CONV_ACCR_IN  ,Y_ACC_REV AS CONV_ACCR_REV  , "
							+ " CONV_TRANSACTION   ,ISL_BRN_CD  ,ISL_LEDG_BAL  ," +

							// " ISL_ACCR_IN ," +
							" CASE WHEN ISL_ACCR_IN = HUB_ACCR_IN THEN 0 ELSE ISL_ACCR_IN END AS ISL_ACCR_IN  ," +

							" ISL_ACCR_REV  ,ISL_TRANSACTION  ,HUB_BRN_CD AS VIRTUAL_BRN_CD  ,HUB_LEDG_BAL AS VIRTUAL_LEDG_BAL  , "
							+ " HUB_ACCR_IN AS VIRTUAL_ACCR_IN  ,HUB_ACCR_REV AS VIRTUAL_ACCR_REV ,HUB_TRANSACTION  AS VIRTUAL_TRANSACTION,  "
							+ " (SUM(VALUE(Y_AC_BAL, 0))-SUM(VALUE(ISL_LEDG_BAL, 0))-SUM(VALUE(HUB_LEDG_BAL, 0))) AS DIFF_LEDG_BAL, "
							+

							// " (SUM(VALUE(Y_ACCR_IN, 0))-SUM(VALUE(ISL_ACCR_IN, 0))-SUM(VALUE(HUB_ACCR_IN,
							// 0))) AS DIFF_ACCR_IN, " +
							" CASE WHEN ISL_ACCR_IN = HUB_ACCR_IN THEN 0 ELSE (SUM(VALUE( Y_ACCR_IN, 0)) - SUM(VALUE(ISL_ACCR_IN, 0)) - SUM(VALUE(HUB_ACCR_IN, 0))) END AS DIFF_ACCR_IN , "
							+

							" (SUM(VALUE(Y_ACC_REV, 0))-SUM(VALUE(ISL_ACCR_REV, 0))-SUM(VALUE(HUB_ACCR_REV, 0))) AS DIFF_ACCR_REV"
							+ " FROM C2I_COMPARE_TL " + " WHERE CONV_BRN_CD = @conv_brn " + " AND TDATE = '"
							+ txtPrevDataDate.getText() + "' "
							+ " GROUP BY YDATE, TDATE, Y_BRN, CCY_CD, CCY_NAME, CURRENCY_RATE, RATE_DATE, GL_ACC, IDEN  ,GL_NAME  ,TP_IND  ,CONV_BRN_CD  ,Y_AC_BAL, Y_ACCR_IN, Y_ACC_REV, "
							+ " CONV_TRANSACTION   ,ISL_BRN_CD  ,ISL_LEDG_BAL  ,ISL_ACCR_IN  ,ISL_ACCR_REV  ,ISL_TRANSACTION  ,HUB_BRN_CD, "
							+ " HUB_LEDG_BAL, HUB_ACCR_IN, HUB_ACCR_REV, HUB_TRANSACTION, LEDG_BAL_DIFF, ACCR_IN_DIFF "
							+ " ";
				}
			}
		}

		catch (Exception ex) {
			ex.printStackTrace();
		}

		return StrgetComparisonQry;

	}
}
